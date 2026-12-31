//! Serves connections, with limits on the time that a client can take.

use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::Listener;
use axum::Router;
use gateway_core::LimitsConfig;
use http_body::{Frame, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::Sleep;
use tracing::debug;

use crate::AppState;

/// Converts a listener's peer address into an optional [`SocketAddr`] for [`ConnectInfo`].
pub trait IntoPeerSocketAddr {
    fn into_peer_socket_addr(self) -> Option<SocketAddr>;
}

impl IntoPeerSocketAddr for SocketAddr {
    fn into_peer_socket_addr(self) -> Option<SocketAddr> {
        Some(self)
    }
}

impl IntoPeerSocketAddr for () {
    fn into_peer_socket_addr(self) -> Option<SocketAddr> {
        None
    }
}

/// Accepts HTTP/1.1 and HTTP/2 (prior-knowledge h2c) connections until `shutdown` is ready, and
/// then waits until the open requests end.
///
/// Supporting both protocols on the same listener allows REST, gRPC, and WebSocket voice traffic
/// to share one port. `axum::serve` has no time limits. Protocol upgrades are enabled for
/// WebSocket voice sessions and the allowlisted `CONNECT` proxy; regular routes never request an
/// upgrade.
pub async fn serve<L>(
    mut listener: L,
    app: Router,
    limits: &LimitsConfig,
    shutdown: impl Future<Output = ()>,
) where
    L: Listener,
    L::Addr: IntoPeerSocketAddr,
{
    let write_timeout = Duration::from_secs(limits.response_write_timeout_secs.into());
    let header_read_timeout = Duration::from_secs(limits.header_read_timeout_secs.into());
    let mut http = auto::Builder::new(TokioExecutor::new());
    http.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_read_timeout);
    http.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(u32::try_from(limits.max_concurrent_requests).ok())
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20))
        .max_header_list_size(16 * 1024);
    let base_service = TowerToHyperService::new(app);
    let connections = GracefulShutdown::new();
    let mut shutdown = pin!(shutdown);
    loop {
        let (stream, peer_addr) = tokio::select! {
            (stream, addr) = listener.accept() => (stream, addr.into_peer_socket_addr()),
            () = &mut shutdown => break,
        };
        let stream = TokioIo::new(ImpatientWriter {
            stream,
            timeout: write_timeout,
            stalled: None,
        });
        let (abort_tx, mut abort_rx) = watch::channel(false);
        let service = GuardResponseService {
            inner: base_service.clone(),
            peer_addr,
            timeout: write_timeout,
            abort: abort_tx,
        };
        let http = http.clone();
        let watcher = connections.watcher();
        tokio::spawn(async move {
            let connection = http.serve_connection_with_upgrades(stream, service);
            let aborted = async move {
                while !*abort_rx.borrow_and_update() {
                    if abort_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            };
            tokio::select! {
                result = watcher.watch(connection) => {
                    if let Err(error) = result {
                        debug!(%error, "connection ended with an error");
                    }
                }
                () = aborted => {
                    debug!(?write_timeout, "aborted connection after response write timeout");
                }
            }
        });
    }
    drop(listener);
    connections.shutdown().await;
}

/// Wraps each response body on a connection with [`WriteStallGuardBody`] so HTTP/2 flow-control
/// stalls (such as `SETTINGS_INITIAL_WINDOW_SIZE = 0`) trigger a connection abort after `timeout`,
/// even when no TCP `poll_write` ever blocks.
struct GuardResponseService<S> {
    inner: S,
    peer_addr: Option<SocketAddr>,
    timeout: Duration,
    abort: watch::Sender<bool>,
}

impl<S: Clone> Clone for GuardResponseService<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            peer_addr: self.peer_addr,
            timeout: self.timeout,
            abort: self.abort.clone(),
        }
    }
}

impl<S, B> hyper::service::Service<http::Request<hyper::body::Incoming>> for GuardResponseService<S>
where
    S: hyper::service::Service<http::Request<hyper::body::Incoming>, Response = Response<B>>,
    S::Future: Send + 'static,
    S::Error: 'static,
    B: HttpBody + Unpin + Send + 'static,
{
    type Response = Response<WriteStallGuardBody<B>>;
    type Error = S::Error;
    type Future =
        Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

    fn call(&self, mut req: http::Request<hyper::body::Incoming>) -> Self::Future {
        if let Some(addr) = self.peer_addr {
            req.extensions_mut().insert(ConnectInfo(addr));
        }
        let future = self.inner.call(req);
        let timeout = self.timeout;
        let abort = self.abort.clone();
        Box::pin(async move {
            let response = future.await?;
            Ok(response.map(|body| WriteStallGuardBody::new(body, timeout, abort)))
        })
    }
}

/// Tracks whether hyper has stalled after receiving a data frame from the response body.
///
/// While the inner body returns `Poll::Pending` (for example, an idle `WatchPoolEvents` gRPC
/// stream or a proxy waiting for upstream data), the timer stays disarmed so idle streams never
/// time out. When a data frame is yielded, the timer starts for `timeout`. It is cancelled as soon
/// as hyper calls `poll_frame` again or drops the body.
struct WriteStallGuardBody<B> {
    inner: B,
    timeout: Duration,
    abort: watch::Sender<bool>,
    stall_timer: Option<AbortHandle>,
}

impl<B> WriteStallGuardBody<B> {
    fn new(inner: B, timeout: Duration, abort: watch::Sender<bool>) -> Self {
        Self {
            inner,
            timeout,
            abort,
            stall_timer: None,
        }
    }

    fn disarm(&mut self) {
        if let Some(handle) = self.stall_timer.take() {
            handle.abort();
        }
    }

    fn arm(&mut self) {
        self.disarm();
        let timeout = self.timeout;
        let abort = self.abort.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            let _ = abort.send(true);
        })
        .abort_handle();
        self.stall_timer = Some(handle);
    }
}

impl<B> Drop for WriteStallGuardBody<B> {
    fn drop(&mut self) {
        self.disarm();
    }
}

impl<B: HttpBody + Unpin> HttpBody for WriteStallGuardBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        // Hyper came back for the next frame, so the previous frame is no longer stalled.
        this.disarm();
        let poll = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(ref frame))) = poll {
            if frame.is_data() {
                this.arm();
            }
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// A connection that fails when the client accepts no data for too long. The failure drops the
/// response, and with it the slot and the upstream connection.
struct ImpatientWriter<S> {
    stream: S,
    timeout: Duration,
    /// Runs while a write waits for the client.
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<S: AsyncWrite + Unpin> ImpatientWriter<S> {
    fn poll_with_timeout<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let result = write(Pin::new(&mut self.stream), cx);
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let timeout = self.timeout;
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        ready!(stalled.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ImpatientWriter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ImpatientWriter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_with_timeout(cx, |stream, cx| stream.poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_timeout(cx, |stream, cx| stream.poll_flush(cx))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_timeout(cx, |stream, cx| stream.poll_shutdown(cx))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_with_timeout(cx, |stream, cx| stream.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// The client did not send its request body in time.
#[derive(Debug, thiserror::Error)]
#[error("the request body did not arrive in time")]
pub struct BodyTimeout;

/// Limits the time that a handler waits for a request body.
pub(crate) async fn limit_body_time(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let time = Duration::from_secs(state.config.limits.body_read_timeout_secs.into());
    let req = req.map(|inner| {
        Body::new(DeadlineBody {
            inner,
            time,
            deadline: None,
        })
    });
    next.run(req).await
}

struct DeadlineBody {
    inner: Body,
    time: Duration,
    /// Starts when the handler reads the body for the first time.
    deadline: Option<Pin<Box<Sleep>>>,
}

impl HttpBody for DeadlineBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        let deadline = this
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.time)));
        if deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(axum::Error::new(BodyTimeout))));
        }
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn serve_injects_connect_info_for_tcp_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve(listener, app, &LimitsConfig::default(), async move {
                let _ = rx.await;
            })
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected response: {resp}"
        );
        assert!(
            resp.ends_with("127.0.0.1"),
            "expected peer ip in body: {resp}"
        );

        let _ = tx.send(());
        server.await.unwrap();
    }
}
