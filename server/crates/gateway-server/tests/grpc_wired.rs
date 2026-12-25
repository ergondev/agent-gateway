use std::time::Duration;

use gateway_admin::grpc::proto::{self, admin_service_client::AdminServiceClient};
use gateway_core::{AdminToken, GatewayConfig};
use gateway_server::{build_router, AppState};
use tonic::{Code, Request};

fn signed<T>(message: T) -> Request<T> {
    let mut request = Request::new(message);
    let value = "Bearer wired-token".parse().unwrap();
    request.metadata_mut().insert("authorization", value);
    request
}

#[tokio::test]
async fn grpc_works_behind_the_metrics_and_drain_layers() {
    let state =
        AppState::new(GatewayConfig::default()).with_admin_token(AdminToken::new("wired-token"));
    let drain = state.drain.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(state);
    tokio::spawn(async move { axum::serve(listener, router).await });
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
}
