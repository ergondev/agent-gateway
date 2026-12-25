//! Moves the bytes of an open tunnel.

use std::io;
use std::time::Duration;

use tokio::io::{split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, timeout};

use super::client_hello::{Hello, HelloInspector};
use super::meter::OpenTunnel;
use super::policy::{normal_host, Allowed, TargetKind};
use super::TimeLimits;

const BUFFER_BYTES: usize = 16 * 1024;

/// Why a tunnel ended before both sides closed it.
#[derive(Debug, thiserror::Error)]
pub(super) enum TunnelError {
    #[error("the client connection cannot become a tunnel: {0}")]
    Upgrade(hyper::Error),
    #[error("{0}")]
    TlsName(&'static str),
    #[error("the client sent no TLS hello in time")]
    HelloTimeout,
    #[error("the tunnel was idle for too long")]
    Idle,
    #[error("the app token is no longer valid")]
    TokenLost,
    #[error("the tunnel reached its longest age")]
    TooOld,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Relays both directions until both sides close. A paid-API target gets no byte before the TLS
/// server name was checked.
pub(super) async fn relay(
    client: impl AsyncRead + AsyncWrite,
    upstream: impl AsyncRead + AsyncWrite,
    target: &Allowed,
    tunnel: &OpenTunnel,
    limits: &TimeLimits,
) -> Result<(), TunnelError> {
    let (mut client_in, client_out) = split(client);
    let (upstream_in, mut upstream_out) = split(upstream);
    if target.kind == TargetKind::PaidApi {
        let hello = timeout(
            limits.connect_timeout,
            read_hello(&mut client_in, &target.host),
        )
        .await
        .map_err(|_| TunnelError::HelloTimeout)??;
        upstream_out.write_all(&hello).await?;
        tunnel.add_sent(hello.len());
    }
    let both = async {
        tokio::try_join!(
            pump(client_in, upstream_out, |len| tunnel.add_sent(len)),
            pump(upstream_in, client_out, |len| tunnel.add_received(len)),
        )
    };
    tokio::select! {
        result = both => Ok(result.map(|_| ())?),
        () = idle(tunnel, limits.idle_timeout) => Err(TunnelError::Idle),
    }
}

/// Reads the client's first bytes until they name the TLS server, which must be `host`.
async fn read_hello(
    client: &mut (impl AsyncRead + Unpin),
    host: &str,
) -> Result<Vec<u8>, TunnelError> {
    let mut seen = Vec::with_capacity(BUFFER_BYTES);
    let mut inspector = HelloInspector::default();
    loop {
        if client.read_buf(&mut seen).await? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        match inspector.inspect(&seen) {
            Hello::Partial => {}
            Hello::ServerName(name) if normal_host(&name).as_deref() == Some(host) => {
                return Ok(seen);
            }
            Hello::ServerName(_) => {
                return Err(TunnelError::TlsName(
                    "the TLS server name is not the CONNECT host",
                ));
            }
            Hello::Refused(reason) => return Err(TunnelError::TlsName(reason)),
        }
    }
}

async fn pump(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    count: impl Fn(usize),
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER_BYTES];
    loop {
        let len = from.read(&mut buffer).await?;
        if len == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..len]).await?;
        to.flush().await?;
        count(len);
    }
}

/// Returns after a full `limit` in which no byte moved.
async fn idle(tunnel: &OpenTunnel, limit: Duration) {
    let mut before = tunnel.bytes();
    loop {
        sleep(limit).await;
        let now = tunnel.bytes();
        if now == before {
            return;
        }
        before = now;
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::super::client_hello::sample_hello;
    use super::super::meter::TunnelMeter;
    use super::*;

    const HOST: &str = "api.openai.com";

    fn limits() -> TimeLimits {
        TimeLimits {
            connect_timeout: Duration::from_millis(200),
            idle_timeout: Duration::from_millis(200),
            token_recheck: Duration::from_secs(60),
            max_age: None,
        }
    }

    /// Runs one paid-API tunnel. Returns its result and every byte that the upstream saw.
    async fn send(first: &[u8]) -> (Result<(), TunnelError>, Vec<u8>) {
        let target = Allowed {
            host: HOST.to_string(),
            port: 443,
            kind: TargetKind::PaidApi,
        };
        let meter = TunnelMeter::default();
        let tunnel = meter.open("app", &target.label());
        let (mut client, client_end) = duplex(BUFFER_BYTES);
        let (upstream_end, mut upstream) = duplex(BUFFER_BYTES);
        client.write_all(first).await.expect("the pipe has room");
        client.shutdown().await.expect("the pipe is open");
        let serve = async {
            let mut seen = Vec::new();
            let read = upstream.read_to_end(&mut seen).await;
            drop(upstream);
            read.expect("the pipe is open");
            seen
        };
        let limits = limits();
        tokio::join!(
            relay(client_end, upstream_end, &target, &tunnel, &limits),
            serve
        )
    }

    #[tokio::test]
    async fn a_matching_server_name_passes_with_all_its_bytes() {
        let mut bytes = sample_hello(Some(HOST), false, 4096);
        bytes.extend(b"early data");
        let (result, seen) = send(&bytes).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(seen, bytes);
    }

    #[tokio::test]
    async fn another_server_name_never_reaches_the_upstream() {
        for first in [
            sample_hello(Some("chatgpt.com"), false, 4096),
            sample_hello(Some(HOST), true, 4096),
            sample_hello(None, false, 4096),
            b"GET / HTTP/1.1\r\nhost: chatgpt.com\r\n\r\n".to_vec(),
        ] {
            let (result, seen) = send(&first).await;
            assert!(matches!(result, Err(TunnelError::TlsName(_))), "{result:?}");
            assert!(seen.is_empty());
        }
    }

    #[tokio::test]
    async fn an_idle_tunnel_closes() {
        let target = Allowed {
            host: "model.example".to_string(),
            port: 11434,
            kind: TargetKind::LocalModel,
        };
        let meter = TunnelMeter::default();
        let tunnel = meter.open("app", &target.label());
        let (_client, client_end) = duplex(64);
        let (upstream_end, _upstream) = duplex(64);
        let result = relay(client_end, upstream_end, &target, &tunnel, &limits()).await;
        assert!(matches!(result, Err(TunnelError::Idle)));
    }

    #[tokio::test]
    async fn a_client_that_sends_no_hello_is_dropped() {
        let target = Allowed {
            host: HOST.to_string(),
            port: 443,
            kind: TargetKind::PaidApi,
        };
        let meter = TunnelMeter::default();
        let tunnel = meter.open("app", &target.label());
        let (_client, client_end) = duplex(64);
        let (upstream_end, _upstream) = duplex(64);
        let result = relay(client_end, upstream_end, &target, &tunnel, &limits()).await;
        assert!(matches!(result, Err(TunnelError::HelloTimeout)));
    }
}
