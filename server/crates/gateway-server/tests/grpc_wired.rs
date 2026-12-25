use std::time::Duration;

use gateway_admin::grpc::proto::{self, admin_service_client::AdminServiceClient};
use gateway_core::{AdminToken, GatewayConfig};
use gateway_server::serve::serve;
use gateway_server::{build_router, AppState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tonic::{Code, Request};

fn signed<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    let value = "Bearer wired-token".parse().unwrap();
    request.metadata_mut().insert("authorization", value);
    request
}

async fn http1_request(addr: std::net::SocketAddr, raw: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn grpc_and_http1_work_through_production_serve_listener() {
    let config = GatewayConfig::default();
    let limits = config.limits.clone();
    let state = AppState::new(config).with_admin_token(AdminToken::new("wired-token"));
    let drain = state.drain.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let address = format!("http://{addr}");
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve(listener, router, &limits, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // HTTP/1.1 healthz check shares the same listener as HTTP/2 gRPC.
    let health = http1_request(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        health.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP/1.1 200 OK, got: {health}"
    );

    // Create an app over HTTP/1.1 REST so we can rotate its token via gRPC.
    let body = r#"{"create_only":true}"#;
    let create_req = format!(
        "PUT /v1/admin/apps/grpc-demo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wired-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let created = http1_request(addr, &create_req).await;
    assert!(
        created.starts_with("HTTP/1.1 201 Created"),
        "expected HTTP/1.1 201 Created, got: {created}"
    );

    // HTTP/2 prior-knowledge (h2c) gRPC client against the production serve() listener.
    let channel = tonic::transport::Endpoint::from_shared(address)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = AdminServiceClient::new(channel);

    let refused = client
        .get_overview(proto::GetOverviewRequest {})
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::Unauthenticated);

    let overview = client
        .get_overview(signed(proto::GetOverviewRequest {}))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(overview.status(), proto::GatewayStatus::Ok);

    let rotated = client
        .rotate_app_token(signed(proto::RotateAppTokenRequest {
            app_name: "grpc-demo".to_string(),
            overlap_secs: Some(60),
            force: false,
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rotated.app_name, "grpc-demo");
    assert!(!rotated.token.is_empty());

    let missing = client
        .rotate_app_token(signed(proto::RotateAppTokenRequest {
            app_name: "does-not-exist".to_string(),
            overlap_secs: Some(60),
            force: false,
        }))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::NotFound);

    let watch = client
        .watch_pool_events(signed(proto::WatchPoolEventsRequest::default()))
        .await;
    let mut watch = watch.unwrap().into_inner();
    assert_eq!(
        drain.inflight_count(),
        1,
        "the open watch counts as one request"
    );
    drain.begin_readiness_drain();
    let end = tokio::time::timeout(Duration::from_secs(5), watch.message())
        .await
        .unwrap();
    assert_eq!(end.unwrap_err().code(), Code::Unavailable);
    let idle = async {
        while drain.inflight_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), idle)
        .await
        .expect("an open watch never holds up a drain");

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("graceful shutdown completes")
        .unwrap();
}
