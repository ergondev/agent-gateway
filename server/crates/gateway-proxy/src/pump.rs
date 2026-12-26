//! Moves a response body from the upstream to the client in a task of its own.
//!
//! The task owns the permit of the request. It ends when the client has the whole body, when the client
//! goes away, or at the deadline. A client that stops reading therefore cannot keep a slot for ever.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use gateway_core::MetricsRegistry;
use tokio::sync::{mpsc, watch};
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::admission::ProxyPermit;
use crate::error::ProxyError;
use crate::passthrough::transport_error;
use crate::payload::JsonInspector;
use crate::redact::SecretFilter;
use crate::sse::{SseInspector, SseStreamMetrics, TokenUsage};

pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ProxyError>> + Send>>;

/// Parts that wait for the client. The upstream waits when there are more.
const QUEUED_PARTS: usize = 4;

/// What the gateway does with a body while it passes.
pub(crate) enum Filter {
    Events(Box<SseInspector>, StreamReport),
    Json(Box<JsonInspector>, Option<watch::Sender<TokenUsage>>),
    Plain(Box<SecretFilter>),
}

impl Filter {
    fn push(&mut self, part: &[u8]) -> Vec<u8> {
        match self {
            Self::Events(inspector, _) => inspector.push(part),
            Self::Json(inspector, _) => inspector.push(part),
            Self::Plain(filter) => filter.push(part),
        }
    }

    fn release_rest(&mut self) -> Vec<u8> {
        match self {
            Self::Events(inspector, _) => inspector.release_rest(),
            Self::Json(inspector, _) => inspector.release_rest(),
            Self::Plain(filter) => filter.finish(),
        }
    }
}

/// Where the numbers of an event stream go.
pub(crate) struct StreamReport {
    pub metrics: Arc<SseStreamMetrics>,
    pub registry: Option<Arc<MetricsRegistry>>,
    pub provider: &'static str,
    pub usage_tx: Option<watch::Sender<TokenUsage>>,
}

enum Message {
    Data(Bytes),
    End,
    Failed(ProxyError),
}

enum Outcome {
    Complete,
    Failed(ProxyError),
    ClientGone,
}

/// Streams the body of `response` to the client.
pub(crate) fn relay(
    upstream: String,
    response: reqwest::Response,
    filter: Filter,
    permit: Arc<ProxyPermit>,
    deadline: Instant,
    abort: Option<CancellationToken>,
) -> ByteStream {
    relay_with_prefix(
        upstream,
        response,
        Bytes::new(),
        filter,
        permit,
        deadline,
        abort,
    )
}

/// Streams `prefix` followed by the remainder of `response` to the client.
pub(crate) fn relay_with_prefix(
    upstream: String,
    mut response: reqwest::Response,
    prefix: Bytes,
    mut filter: Filter,
    permit: Arc<ProxyPermit>,
    deadline: Instant,
    abort: Option<CancellationToken>,
) -> ByteStream {
    let (sender, receiver) = mpsc::channel(QUEUED_PARTS);
    tokio::spawn(async move {
        if !prefix.is_empty() && sender.send(Message::Data(prefix)).await.is_err() {
            return;
        }
        let copy = copy(
            &upstream,
            &mut response,
            &mut filter,
            &sender,
            abort.as_ref(),
        );
        let outcome = timeout_at(deadline, copy)
            .await
            .unwrap_or(Outcome::Failed(ProxyError::UpstreamTimeout));
        // The numbers must be complete before the client sees the end of the stream.
        match &filter {
            Filter::Events(inspector, report) => {
                let stats = inspector.stats();
                if let Some(tx) = &report.usage_tx {
                    let _ = tx.send(stats.usage.clone());
                }
                let errors = stats.error_events + u64::from(matches!(outcome, Outcome::Failed(_)));
                report.metrics.record(errors, &stats.usage);
                if let (Some(registry), 1..) = (&report.registry, errors) {
                    registry.record_stream_errors(report.provider, errors);
                }
            }
            Filter::Json(inspector, Some(tx)) => {
                let _ = tx.send(inspector.usage().clone());
            }
            Filter::Json(_, None) | Filter::Plain(_) => {}
        }
        let last = match outcome {
            Outcome::Complete => Message::End,
            Outcome::Failed(error) => Message::Failed(error),
            Outcome::ClientGone => return,
        };
        finish(&sender, last, permit, deadline).await;
    });
    client_body(receiver)
}

/// Sends `body` that the gateway has in memory.
pub(crate) fn send_all(body: Bytes, permit: Arc<ProxyPermit>, deadline: Instant) -> ByteStream {
    let (sender, receiver) = mpsc::channel(QUEUED_PARTS);
    tokio::spawn(async move {
        if sender.send(Message::Data(body)).await.is_ok() {
            finish(&sender, Message::End, permit, deadline).await;
        }
    });
    client_body(receiver)
}

/// Sends a redacted `prefix` that arrived before an upstream read failure, then fails the stream.
pub(crate) fn send_prefix_and_fail(
    prefix: Bytes,
    error: ProxyError,
    permit: Arc<ProxyPermit>,
    deadline: Instant,
) -> ByteStream {
    let (sender, receiver) = mpsc::channel(QUEUED_PARTS);
    tokio::spawn(async move {
        if !prefix.is_empty() && sender.send(Message::Data(prefix)).await.is_err() {
            return;
        }
        finish(&sender, Message::Failed(error), permit, deadline).await;
    });
    client_body(receiver)
}

async fn copy(
    upstream: &str,
    response: &mut reqwest::Response,
    filter: &mut Filter,
    sender: &mpsc::Sender<Message>,
    abort: Option<&CancellationToken>,
) -> Outcome {
    loop {
        if abort.is_some_and(CancellationToken::is_cancelled) {
            return Outcome::Failed(ProxyError::Aborted);
        }
        let part = match abort {
            Some(token) => tokio::select! {
                biased;
                () = token.cancelled() => return Outcome::Failed(ProxyError::Aborted),
                part = response.chunk() => part,
                // Notices a client that goes away while the upstream is silent.
                () = sender.closed() => return Outcome::ClientGone,
            },
            None => tokio::select! {
                part = response.chunk() => part,
                // Notices a client that goes away while the upstream is silent.
                () = sender.closed() => return Outcome::ClientGone,
            },
        };
        let (bytes, is_end) = match part {
            Ok(Some(part)) => (filter.push(&part), false),
            Ok(None) => (filter.release_rest(), true),
            // The bytes that the filter holds can be the first part of a secret. They do not go out.
            Err(error) => return Outcome::Failed(transport_error(upstream, error)),
        };
        match &*filter {
            Filter::Events(inspector, report) => {
                if let Some(tx) = &report.usage_tx {
                    let current = &inspector.stats().usage;
                    if *tx.borrow() != *current {
                        let _ = tx.send(current.clone());
                    }
                }
            }
            Filter::Json(inspector, Some(tx)) => {
                let current = inspector.usage();
                if *tx.borrow() != *current {
                    let _ = tx.send(current.clone());
                }
            }
            Filter::Json(_, None) | Filter::Plain(_) => {}
        }
        if !bytes.is_empty() && sender.send(Message::Data(bytes.into())).await.is_err() {
            return Outcome::ClientGone;
        }
        if is_end {
            return Outcome::Complete;
        }
    }
}

/// Sends the last message, and keeps the permit until the client has read it.
async fn finish(
    sender: &mpsc::Sender<Message>,
    last: Message,
    permit: Arc<ProxyPermit>,
    deadline: Instant,
) {
    let _ = timeout_at(deadline, async {
        if sender.send(last).await.is_ok() {
            sender.closed().await;
        }
    })
    .await;
    drop(permit);
}

fn client_body(receiver: mpsc::Receiver<Message>) -> ByteStream {
    Box::pin(ClientBody {
        receiver: Some(receiver),
    })
}

struct ClientBody {
    receiver: Option<mpsc::Receiver<Message>>,
}

impl Stream for ClientBody {
    type Item = Result<Bytes, ProxyError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let Some(receiver) = &mut self.receiver else {
            return Poll::Ready(None);
        };
        let item = match ready!(receiver.poll_recv(cx)) {
            Some(Message::Data(bytes)) => return Poll::Ready(Some(Ok(bytes))),
            Some(Message::End) => None,
            Some(Message::Failed(error)) => Some(Err(error)),
            // Without the last message, the body is not complete. The client must see that.
            None => Some(Err(ProxyError::UpstreamTransport(
                "the response ended too early".to_string(),
            ))),
        };
        self.receiver = None;
        Poll::Ready(item)
    }
}
