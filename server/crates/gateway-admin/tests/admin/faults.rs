//! What callers see when a backend misbehaves.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::StatusCode;
use gateway_admin::{
    AdminApi, AdminError, LocalReplica, Replica, ReplicaScope, ReplicaSource, StoreAdminProvider,
};
use gateway_core::AdminToken;
use gateway_store::{
    AppTokenAuthRecord, AppTokenMetadata, AppTokenStore, InMemoryStore, StoreError,
    UpsertAppTokenRequest, UpsertAppTokenResult,
};
use serde_json::{json, Value};
use tonic::Code;

use crate::grpc::{connect, proto};
use crate::{Gateway, TOKEN};

/// Never answers, and says why in words that only the logs may hold.
struct Down;

fn down<T>() -> Result<T, StoreError> {
    Err(StoreError::Unavailable(
        "postgres://gateway:hunter2@db refused".to_string(),
    ))
}

#[async_trait]
impl AppTokenStore for Down {
    async fn get_app_auth(&self, _: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        down()
    }
    async fn lookup_by_token_hash(
        &self,
        _: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        down()
    }
    async fn upsert_or_rotate_app(
        &self,
        _: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        down()
    }
    async fn create_app(
        &self,
        _: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        down()
    }
    async fn update_or_rotate_app(
        &self,
        _: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError> {
        down()
    }
    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        down()
    }
    async fn revoke_app(&self, _: &str) -> Result<bool, StoreError> {
        down()
    }
}

/// Loses each app right after a lookup, as another admin does who deletes it at that moment.
struct Forgetful(InMemoryStore);

#[async_trait]
impl AppTokenStore for Forgetful {
    async fn get_app_auth(&self, name: &str) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        let app = self.0.get_app_auth(name).await?;
        self.0.revoke_app(name).await?;
        Ok(app)
    }
    async fn lookup_by_token_hash(
        &self,
        hash: &str,
    ) -> Result<Option<AppTokenAuthRecord>, StoreError> {
        self.0.lookup_by_token_hash(hash).await
    }
    async fn upsert_or_rotate_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        self.0.upsert_or_rotate_app(request).await
    }
    async fn create_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<UpsertAppTokenResult, StoreError> {
        self.0.create_app(request).await
    }
    async fn update_or_rotate_app(
        &self,
        request: UpsertAppTokenRequest,
    ) -> Result<Option<UpsertAppTokenResult>, StoreError> {
        self.0.update_or_rotate_app(request).await
    }
    async fn list_apps(&self) -> Result<Vec<AppTokenMetadata>, StoreError> {
        self.0.list_apps().await
    }
    async fn revoke_app(&self, name: &str) -> Result<bool, StoreError> {
        self.0.revoke_app(name).await
    }
}

/// A replica registry that does not answer.
struct NoRegistry;

#[async_trait]
impl ReplicaSource for NoRegistry {
    fn is_draining(&self) -> bool {
        false
    }

    async fn list_replicas(&self) -> Result<(ReplicaScope, Vec<Replica>), AdminError> {
        down().map_err(AdminError::from)
    }
}

fn gateway_with(apps: Arc<dyn AppTokenStore>) -> Gateway {
    let gateway = Gateway::new();
    let replica = LocalReplica::new("replica-1", gateway.drain.clone());
    serve_from(gateway, apps, replica)
}

fn serve_from(
    gateway: Gateway,
    apps: Arc<dyn AppTokenStore>,
    replicas: impl ReplicaSource + 'static,
) -> Gateway {
    let provider = StoreAdminProvider::new(apps, Arc::new(InMemoryStore::new()), replicas);
    Gateway {
        router: AdminApi::new(Arc::new(provider), AdminToken::new(TOKEN)).router(),
        ..gateway
    }
}

#[tokio::test]
async fn a_store_failure_keeps_its_details_private() {
    let gateway = gateway_with(Arc::new(Down));
    for (method, path) in [
        ("GET", "/apps"),
        ("GET", "/apps/bot"),
        ("PUT", "/apps/bot"),
        ("DELETE", "/apps/bot"),
    ] {
        let (status, answer) = gateway.call(method, path, json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
        assert_eq!(answer["error"], "store_unavailable");
        assert!(!answer.to_string().contains("postgres"), "{answer}");
    }
    let overview = gateway.get("/overview").await;
    assert_eq!(
        (&overview["status"], &overview["apps"]),
        (&json!("degraded"), &Value::Null)
    );
    assert!(
        overview["today"].is_object(),
        "one failure does not hide the rest"
    );
    assert!(!overview.to_string().contains("postgres"));

    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::RotateAppTokenRequest {
        app_name: "bot".to_string(),
        ..Default::default()
    };
    let status = client.rotate_app_token(request).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    assert!(!status.message().contains("postgres"));
}

#[tokio::test]
async fn a_rotation_never_revives_a_deleted_app() {
    let gateway = gateway_with(Arc::new(Forgetful(InMemoryStore::new())));
    gateway
        .ok("PUT", "/apps/bot", json!({"daily_token_cap": 10}))
        .await;
    // Delete the app before rotating; atomic update_or_rotate_app must return NotFound
    // and never revive the deleted app.
    gateway.ok("DELETE", "/apps/bot", Value::Null).await;
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::RotateAppTokenRequest {
        app_name: "bot".to_string(),
        ..Default::default()
    };
    let status = client.rotate_app_token(request).await.unwrap_err();
    assert_eq!(status.code(), Code::NotFound);
    assert_eq!(
        gateway.get("/apps").await["apps"],
        json!([]),
        "it would have no caps"
    );
}

#[tokio::test]
async fn the_overview_survives_a_lost_replica_registry() {
    let gateway = serve_from(Gateway::new(), Arc::new(InMemoryStore::new()), NoRegistry);
    let overview = gateway.get("/overview").await;
    assert_eq!(overview["status"], "degraded");
    assert_eq!(
        overview["status_reasons"],
        json!(["the replica registry did not answer"])
    );
    assert_eq!(overview["replicas"], Value::Null);
    assert!(overview["apps"].is_object() && overview["today"].is_object());

    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let overview = client
        .get_overview(proto::GetOverviewRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(overview.status(), proto::GatewayStatus::Degraded);
    assert!(overview.replicas.is_none() && overview.apps.is_some());
}
