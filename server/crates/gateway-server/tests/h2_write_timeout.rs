use std::sync::Arc;
use std::time::{Duration, Instant};

use gateway_admin::grpc::proto::{self, admin_service_client::AdminServiceClient};
use gateway_admin::{AdminApi, AdminDataProvider, InMemoryAdminProvider, PoolEvent, PoolEventKind};
use gateway_core::{AdminToken, GatewayConfig, LimitsConfig};
use gateway_server::serve::serve;
use gateway_server::{build_router, AppState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tonic::Request;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn hpack_literal(index: u8, value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    assert!(bytes.len() < 127);
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.push(index);
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    out
}

fn h2_get_headers(path: &str) -> Vec<u8> {
    let mut block = vec![0x82, 0x86]; // :method GET, :scheme http
    block.extend_from_slice(&hpack_literal(4, path)); // :path
    block.extend_from_slice(&hpack_literal(1, "localhost")); // :authority
    block
}

async fn send_zero_window_healthz_streams(addr: std::net::SocketAddr, count: u32) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut settings = Vec::with_capacity(6);
    settings.extend_from_slice(&4u16.to_be_bytes()); // SETTINGS_INITIAL_WINDOW_SIZE
    settings.extend_from_slice(&0u32.to_be_bytes());

    let mut payload = Vec::new();
    payload.extend_from_slice(H2_PREFACE);
    payload.extend_from_slice(&h2_frame(4, 0, 0, &settings));
    let headers = h2_get_headers("/healthz");
    for i in 0..count {
        let stream_id = 1 + i * 2;
        payload.extend_from_slice(&h2_frame(1, 0x05, stream_id, &headers)); // END_STREAM | END_HEADERS
    }
    stream.write_all(&payload).await.unwrap();
    stream
}

async fn drain_until_close(mut stream: TcpStream, limit: Duration) -> Result<Duration, Duration> {
    let start = Instant::now();
    let mut buf = [0u8; 4096];
    let res = tokio::time::timeout(limit, async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    match res {
        Ok(()) => Ok(start.elapsed()),
        Err(_) => Err(start.elapsed()),
    }
}

#[tokio::test]
async fn h2_zero_window_streams_close_and_release_inflight_at_write_timeout() {
    let config = GatewayConfig {
        limits: LimitsConfig {
            response_write_timeout_secs: 1,
            ..LimitsConfig::default()
        },
        ..GatewayConfig::default()
    };
    let limits = config.limits.clone();
    let state = AppState::new(config);
    let drain = state.drain.clone();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let stream = send_zero_window_healthz_streams(addr, 16).await;

    // Wait briefly so the server processes the requests and stalls waiting for stream window.
    let seen_inflight = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if drain.inflight_count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        seen_inflight.is_ok(),
        "expected zero-window streams to hold inflight guards"
    );

    let elapsed = drain_until_close(stream, Duration::from_secs(4))
        .await
        .expect("zero-window HTTP/2 connection must close at response_write_timeout_secs");
    assert!(
        elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(3),
        "expected close near write_timeout (1s), got {elapsed:?}"
    );

    tokio::time::timeout(Duration::from_secs(2), async {
        while drain.inflight_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("inflight count must drop to 0 after write timeout closes connection");

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("server shuts down cleanly")
        .unwrap();
}

#[tokio::test]
async fn h2_zero_window_client_does_not_block_graceful_drain() {
    let config = GatewayConfig {
        drain_delay_secs: 0,
        drain_inflight_secs: 10,
        shutdown_grace_secs: 12,
        limits: LimitsConfig {
            response_write_timeout_secs: 1,
            ..LimitsConfig::default()
        },
        ..GatewayConfig::default()
    };
    let limits = config.limits.clone();
    let state = AppState::new(config);
    let drain = state.drain.clone();
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let drain_for_shutdown = drain.clone();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async move {
            let _ = shutdown_rx.await;
            let _ = drain_for_shutdown.run_graceful_drain().await;
        })
        .await;
    });

    let _client = send_zero_window_healthz_streams(addr, 10).await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while drain.inflight_count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("zero-window streams should register as inflight");

    let start = Instant::now();
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(4), server)
        .await
        .expect("graceful drain with zero-window client must finish well before 12s grace")
        .unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "expected drain close to write_timeout (1s), got {elapsed:?}"
    );
    assert_eq!(drain.inflight_count(), 0);
}

#[tokio::test]
async fn idle_watch_pool_events_stream_survives_write_timeout_and_delivers_event() {
    let config = GatewayConfig {
        limits: LimitsConfig {
            response_write_timeout_secs: 1,
            ..LimitsConfig::default()
        },
        ..GatewayConfig::default()
    };
    let limits = config.limits.clone();
    let drain = gateway_core::DrainController::new(Duration::ZERO, Duration::from_secs(5), 5);
    let provider = Arc::new(InMemoryAdminProvider::new("replica-1", drain));
    let events = provider.events().clone();
    let router = AdminApi::new(provider, AdminToken::new("watch-token")).router::<()>();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = AdminServiceClient::new(channel);
    let mut req = Request::new(proto::WatchPoolEventsRequest::default());
    req.metadata_mut()
        .insert("authorization", "Bearer watch-token".parse().unwrap());
    let mut stream = client.watch_pool_events(req).await.unwrap().into_inner();

    // Stay completely idle longer than 2x response_write_timeout_secs (1s).
    tokio::time::sleep(Duration::from_millis(2500)).await;

    events
        .publish(PoolEvent::new(PoolEventKind::PoolCreated, "created after idle").pool("default"));

    let received = tokio::time::timeout(Duration::from_secs(2), stream.message())
        .await
        .expect("idle WatchPoolEvents stream must still be open after write_timeout")
        .expect("gRPC stream must not error")
        .expect("expected published pool event");
    assert_eq!(received.pool_name.as_deref(), Some("default"));
    assert_eq!(received.detail, "created after idle");

    drop(stream);
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("server shuts down cleanly")
        .unwrap();
}
