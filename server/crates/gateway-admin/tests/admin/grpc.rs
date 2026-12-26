use std::time::Duration;

use axum::http::StatusCode;
use axum::Router;
use chrono::{TimeDelta, Utc};
use gateway_admin::grpc::proto::admin_service_client::AdminServiceClient;
use gateway_admin::{AdminApi, BreakerRecord};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tonic::service::interceptor::InterceptedService;
use tonic::service::Interceptor;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status, Streaming};

pub use gateway_admin::grpc::proto;
use proto::pool_event::State;
use proto::PoolEventKind as Kind;

use crate::{ledger_row, paid_account, Gateway, TOKEN};

/// Sends one `authorization` entry for each token.
pub struct Sign(Vec<String>);

impl Interceptor for Sign {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        for token in &self.0 {
            let value = format!("Bearer {token}").parse().unwrap();
            request.metadata_mut().append("authorization", value);
        }
        Ok(request)
    }
}

type Client = AdminServiceClient<InterceptedService<Channel, Sign>>;

/// Serves the whole router on one port, as the gateway does. Returns its address.
async fn serve(router: &Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let router = router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await });
    address
}

pub async fn connect(router: &Router, tokens: &[&str]) -> Client {
    let address = format!("http://{}", serve(router).await);
    let channel = Endpoint::from_shared(address)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let tokens = tokens.iter().map(|token| token.to_string()).collect();
    AdminServiceClient::with_interceptor(channel, Sign(tokens))
}

/// Calls every RPC and returns how each one failed.
async fn failures(client: &mut Client) -> [Option<Code>; 10] {
    [
        client
            .get_overview(proto::GetOverviewRequest::default())
            .await
            .err(),
        client
            .inspect_dry_run_route(proto::InspectDryRunRouteRequest::default())
            .await
            .err(),
        client
            .list_pools(proto::ListPoolsRequest::default())
            .await
            .err(),
        client
            .list_accounts(proto::ListAccountsRequest::default())
            .await
            .err(),
        client
            .rotate_app_token(proto::RotateAppTokenRequest::default())
            .await
            .err(),
        client
            .query_usage(proto::QueryUsageRequest::default())
            .await
            .err(),
        client
            .watch_pool_events(proto::WatchPoolEventsRequest::default())
            .await
            .err(),
        client
            .list_runaway_breakers(proto::ListRunawayBreakersRequest::default())
            .await
            .err(),
        client
            .trip_runaway_breaker(proto::TripRunawayBreakerRequest::default())
            .await
            .err(),
        client
            .reset_runaway_breaker(proto::ResetRunawayBreakerRequest::default())
            .await
            .err(),
    ]
    .map(|status| {
        assert!(!format!("{status:?}").contains(TOKEN));
        status.map(|status| status.code())
    })
}

#[tokio::test]
async fn every_call_needs_the_admin_token() {
    let gateway = Gateway::new();
    let near_miss = format!("{TOKEN}x");
    let wrong: [(&[&str], Code); 5] = [
        (&[], Code::Unauthenticated),
        (&[""], Code::Unauthenticated),
        (&["wrong"], Code::Unauthenticated),
        (&[&near_miss], Code::Unauthenticated),
        (&[TOKEN, "wrong"], Code::InvalidArgument),
    ];
    for (tokens, code) in wrong {
        let mut client = connect(&gateway.router, tokens).await;
        assert_eq!(failures(&mut client).await, [Some(code); 10], "{tokens:?}");
    }

    let unset = AdminApi::new(gateway.provider.clone(), None).router();
    let mut client = connect(&unset, &[TOKEN]).await;
    assert_eq!(
        failures(&mut client).await,
        [Some(Code::FailedPrecondition); 10]
    );
}

#[tokio::test]
async fn one_port_serves_rest_and_grpc() {
    let gateway = Gateway::new();
    let address = serve(&gateway.router).await;
    let channel = Endpoint::from_shared(format!("http://{address}")).unwrap();
    let channel = channel.connect().await.unwrap();
    let mut client = AdminServiceClient::with_interceptor(channel, Sign(vec![TOKEN.to_string()]));
    let overview = client
        .get_overview(proto::GetOverviewRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(overview.status(), proto::GatewayStatus::Ok);
    assert_eq!(overview.replicas.unwrap().items[0].id, "replica-1");

    let mut stream = TcpStream::connect(&address).await.unwrap();
    let request = format!(
        "GET /v1/admin/overview HTTP/1.1\r\nhost: gateway\r\nauthorization: Bearer {TOKEN}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
}

/// Compares an enum name such as `POOL_STATUS_EMPTY` with its REST form, `empty`.
#[track_caller]
fn same(name: &str, rest: &Value) {
    let rest = rest.as_str().unwrap();
    assert!(
        name.to_lowercase().ends_with(&format!("_{rest}")),
        "{name} is not {rest}"
    );
}

#[tokio::test]
async fn grpc_and_rest_describe_accounts_alike() {
    let gateway = Gateway::with_accounts().await;
    let local = json!({"id": "gpu", "provider": "local_llm", "track": "direct_http", "credential_kind": "local", "pool_name": "gpu"});
    let cloud = json!({"id": "eu", "provider": "bedrock", "track": "direct_http", "credential_kind": "ai_cloud_sso", "pool_name": "eu"});
    let login = json!({"id": "max", "provider": "anthropic", "track": "oauth_official_sdk_cli", "credential_kind": "oauth", "pool_name": "main"});
    for (pool, account) in [("gpu", local), ("eu", cloud), ("main", login)] {
        if pool != "main" {
            gateway
                .ok(
                    "POST",
                    "/pools",
                    json!({"name": pool, "provider": account["provider"]}),
                )
                .await;
        }
        gateway.ok("POST", "/accounts", account).await;
    }
    gateway
        .ok("PUT", "/accounts/eu", json!({"enabled": false}))
        .await;
    let until = Utc::now() + TimeDelta::minutes(5);
    gateway
        .provider
        .pools
        .start_cooldown("first", until, "429")
        .unwrap();

    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let accounts = client
        .list_accounts(proto::ListAccountsRequest::default())
        .await
        .unwrap()
        .into_inner()
        .accounts;
    let rest = gateway.get("/accounts").await;
    let rest = rest["accounts"].as_array().unwrap();
    assert_eq!((accounts.len(), rest.len()), (5, 5));
    for (account, rest) in accounts.iter().zip(rest) {
        assert_eq!(json!(account.id), rest["id"]);
        assert_eq!(json!(account.has_credentials), rest["has_credentials"]);
        assert_eq!(
            account.cooldown_until.is_some(),
            rest["cooldown_until"].is_string()
        );
        same(account.status().as_str_name(), &rest["status"]);
        same(account.auth_class().as_str_name(), &rest["auth_class"]);
        same(account.track().as_str_name(), &rest["track"]);
        same(
            account.credential_kind().as_str_name(),
            &rest["credential_kind"],
        );
    }

    let pools = client
        .list_pools(proto::ListPoolsRequest::default())
        .await
        .unwrap()
        .into_inner()
        .pools;
    let rest = gateway.get("/pools").await;
    for (pool, rest) in pools.iter().zip(rest["pools"].as_array().unwrap()) {
        assert_eq!(json!(pool.name), rest["name"]);
        same(pool.status().as_str_name(), &rest["status"]);
        assert_eq!(
            json!(pool.accounts.as_ref().unwrap().available),
            rest["accounts"]["available"]
        );
    }

    let request = proto::ListAccountsRequest {
        pool_name: Some("main".to_string()),
        status: proto::AccountStatus::CoolingDown.into(),
        ..Default::default()
    };
    let cooling = client
        .list_accounts(request)
        .await
        .unwrap()
        .into_inner()
        .accounts;
    assert_eq!(
        cooling.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        ["first"]
    );
    let request = proto::ListAccountsRequest {
        status: 99,
        ..Default::default()
    };
    let status = client.list_accounts(request).await.unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn a_dry_run_gives_the_same_answer_as_rest() {
    let gateway = Gateway::with_accounts().await;
    let until = Utc::now() + TimeDelta::minutes(5);
    gateway
        .provider
        .pools
        .start_cooldown("first", until, "429")
        .unwrap();
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::InspectDryRunRouteRequest {
        provider: Some("anthropic".to_string()),
        model: "m".to_string(),
        track: proto::Track::DirectHttp.into(),
        ..Default::default()
    };
    let route = client
        .inspect_dry_run_route(request)
        .await
        .unwrap()
        .into_inner();
    let ask = json!({"provider": "anthropic", "model": "m", "track": "direct_http"});
    let rest = gateway.ok("POST", "/dry-run/route", ask).await;
    assert_eq!(json!(route.summary), rest["summary"]);
    same(route.outcome().as_str_name(), &rest["outcome"]);
    assert_eq!(route.selected.unwrap().account_id, "second");
    for (check, rest) in route.checks.iter().zip(rest["checks"].as_array().unwrap()) {
        assert_eq!(json!(check.name), rest["name"]);
        same(check.status().as_str_name(), &rest["status"]);
    }
    let reasons: Vec<_> = route.candidates[0].skip_reasons().collect();
    assert_eq!(reasons, [proto::SkipReason::CoolingDown]);

    let status = client
        .inspect_dry_run_route(proto::InspectDryRunRouteRequest::default())
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn a_token_rotates_with_an_overlap() {
    let gateway = Gateway::new();
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let rotate = |overlap_secs, force| proto::RotateAppTokenRequest {
        app_name: "bot".to_string(),
        overlap_secs,
        force,
    };
    let status = client
        .rotate_app_token(rotate(None, false))
        .await
        .unwrap_err();
    assert_eq!(
        status.code(),
        Code::NotFound,
        "a rotation never creates an app"
    );
    let status = StatusCode::NOT_FOUND;
    gateway
        .refused("GET", "/apps/bot", Value::Null, status)
        .await;

    let first = gateway
        .ok("PUT", "/apps/bot", json!({"daily_token_cap": 5}))
        .await;
    let rotated = client
        .rotate_app_token(rotate(None, false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rotated.overlap_secs, 300);
    assert!(rotated.previous_expires_at.is_some());
    assert!(rotated.token.starts_with("agw_") && json!(rotated.token) != first["token"]);
    assert!(!format!("{rotated:?}").contains(&rotated.token));
    assert_eq!(gateway.get("/apps/bot").await["daily_token_cap"], 5);

    let status = client
        .rotate_app_token(rotate(None, false))
        .await
        .unwrap_err();
    assert_eq!(
        status.code(),
        Code::FailedPrecondition,
        "the overlap is still open"
    );
    let forced = client
        .rotate_app_token(rotate(Some(0), true))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((forced.overlap_secs, forced.previous_expires_at), (0, None));
}

#[tokio::test]
async fn usage_comes_with_groups_and_ledger_pages() {
    let gateway = Gateway::new();
    for (app, cost, at) in [
        ("bot", 100, "2026-03-01T10:00:00Z"),
        ("web", 300, "2026-03-02T10:00:00Z"),
        ("bot", 50, "2026-03-03T10:00:00Z"),
    ] {
        gateway
            .provider
            .usage
            .record(ledger_row(app, "m", cost, at));
    }
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let since = Some(prost_types::Timestamp {
        seconds: "2026-03-01T00:00:00Z"
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
            .timestamp(),
        nanos: 0,
    });
    let until = Some(prost_types::Timestamp {
        seconds: "2026-03-04T00:00:00Z"
            .parse::<chrono::DateTime<chrono::Utc>>()
            .unwrap()
            .timestamp(),
        nanos: 0,
    });
    let ask = |ledger_page_size, ledger_page_token: &str| proto::QueryUsageRequest {
        group_by: proto::UsageDimension::App.into(),
        ledger_page_size,
        ledger_page_token: ledger_page_token.to_string(),
        filter: Some(proto::UsageFilter {
            since,
            until,
            ..Default::default()
        }),
    };
    let usage = client.query_usage(ask(0, "")).await.unwrap().into_inner();
    assert_eq!(usage.totals.unwrap().cost_usd_micros, 450);
    let groups: Vec<_> = usage
        .groups
        .iter()
        .map(|g| (g.key(), g.totals.unwrap().cost_usd_micros))
        .collect();
    assert_eq!(groups, [("web", 300), ("bot", 150)]);
    assert!(usage.ledger.is_empty());

    let page = client.query_usage(ask(2, "")).await.unwrap().into_inner();
    let rest = client
        .query_usage(ask(2, &page.next_ledger_page_token))
        .await
        .unwrap()
        .into_inner();
    let ids: Vec<_> = page
        .ledger
        .iter()
        .chain(&rest.ledger)
        .map(|row| row.id)
        .collect();
    assert_eq!(ids, [3, 2, 1]);
    assert_eq!(rest.next_ledger_page_token, "");

    let since = Some(prost_types::Timestamp {
        seconds: 1_772_445_600,
        nanos: 0,
    }); // 2 March, 10:00 UTC
    let filter = |since| {
        Some(proto::UsageFilter {
            app: Some("web".to_string()),
            since,
            until,
            ..Default::default()
        })
    };
    let request = proto::QueryUsageRequest {
        filter: filter(since),
        ..Default::default()
    };
    let usage = client.query_usage(request).await.unwrap().into_inner();
    assert_eq!(usage.totals.unwrap().requests, 1);
    let broken = Some(prost_types::Timestamp {
        seconds: 0,
        nanos: -1,
    });
    let request = proto::QueryUsageRequest {
        filter: filter(broken),
        ..Default::default()
    };
    for request in [request, ask(501, ""), ask(1, "nonsense")] {
        let status = client.query_usage(request).await.unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
    }
}

// ---------------------------------------------------------------- WatchPoolEvents

async fn next(stream: &mut Streaming<proto::PoolEvent>) -> proto::PoolEvent {
    let message = timeout(Duration::from_secs(5), stream.message()).await;
    message
        .expect("an event in time")
        .unwrap()
        .expect("an open stream")
}

fn breaker(scope_key: &str) -> BreakerRecord {
    let now = Utc::now();
    BreakerRecord {
        scope_key: scope_key.to_string(),
        app_name: None,
        tripped_until: Some(now + TimeDelta::minutes(5)),
        reason: Some("too many errors".to_string()),
        window_start: now,
        request_count: 1,
        token_count: 1,
        error_streak: 1,
        updated_at: now,
    }
}

#[tokio::test]
async fn a_watch_starts_with_a_snapshot_and_follows_changes() {
    let gateway = Gateway::with_accounts().await;
    gateway.provider.runaway.record(breaker("app:bot"));
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::WatchPoolEventsRequest {
        include_snapshot: true,
        ..Default::default()
    };
    let mut stream = client
        .watch_pool_events(request)
        .await
        .unwrap()
        .into_inner();

    let mut snapshot = Vec::new();
    for _ in 0..4 {
        let event = next(&mut stream).await;
        assert_eq!((event.kind(), event.sequence), (Kind::Snapshot, 0));
        snapshot.push(match event.state.unwrap() {
            State::Pool(pool) => pool.name,
            State::Account(account) => account.id,
            State::Breaker(breaker) => breaker.scope_key,
        });
    }
    assert_eq!(snapshot, ["main", "first", "second", "app:bot"]);

    let until = Utc::now() + TimeDelta::minutes(5);
    gateway
        .ok("PUT", "/accounts/first", json!({"enabled": false}))
        .await;
    gateway
        .ok("PUT", "/accounts/first", json!({"enabled": true}))
        .await;
    gateway
        .ok("PUT", "/accounts/first", json!({"priority": 3}))
        .await;
    gateway
        .provider
        .pools
        .start_cooldown("first", until, "429 from the provider")
        .unwrap();
    gateway
        .ok("POST", "/pools/main/cooldown-reset", Value::Null)
        .await;
    gateway.ok("DELETE", "/accounts/first", Value::Null).await;
    gateway
        .ok("POST", "/accounts", paid_account("third", "main", 0))
        .await;
    gateway
        .ok("PUT", "/pools/main", json!({"enabled": false}))
        .await;
    gateway.provider.runaway.record(breaker("app:web"));
    gateway
        .ok("POST", "/runaway", json!({"scope_key": "app:web"}))
        .await;
    let expected = [
        (Kind::AccountDisabled, "first"),
        (Kind::AccountEnabled, "first"),
        (Kind::AccountUpdated, "first"),
        (Kind::CooldownStarted, "first"),
        (Kind::CooldownCleared, "first"),
        (Kind::AccountDeleted, "first"),
        (Kind::AccountCreated, "third"),
        (Kind::PoolUpdated, ""),
        (Kind::RunawayTripped, ""),
        (Kind::RunawayReset, ""),
    ];
    let mut last = None;
    for (kind, account) in expected {
        let event = next(&mut stream).await;
        assert_eq!((event.kind(), event.account_id()), (kind, account));
        assert_eq!(
            event.until.is_some(),
            matches!(kind, Kind::CooldownStarted | Kind::RunawayTripped)
        );
        assert!(
            last.is_none_or(|last| event.sequence == last + 1),
            "no gaps"
        );
        last = Some(event.sequence);
    }
}

#[tokio::test]
async fn a_watch_can_follow_one_pool() {
    let gateway = Gateway::with_accounts().await;
    gateway
        .ok(
            "POST",
            "/pools",
            json!({"name": "other", "provider": "openai"}),
        )
        .await;
    gateway.provider.runaway.record(breaker("app:bot"));
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::WatchPoolEventsRequest {
        pool_names: vec!["other".to_string()],
        include_snapshot: true,
    };
    let mut stream = client
        .watch_pool_events(request)
        .await
        .unwrap()
        .into_inner();
    assert!(
        matches!(next(&mut stream).await.state, Some(State::Pool(pool)) if pool.name == "other")
    );

    gateway
        .ok("PUT", "/accounts/first", json!({"priority": 3}))
        .await;
    gateway.provider.runaway.record(breaker("app:web"));
    gateway
        .ok("PUT", "/pools/other", json!({"enabled": false}))
        .await;
    let event = next(&mut stream).await;
    assert_eq!(
        (event.kind(), event.pool_name()),
        (Kind::PoolUpdated, "other")
    );
}

#[tokio::test]
async fn a_watch_of_one_pool_sees_an_account_leave() {
    let gateway = Gateway::with_accounts().await;
    let spare = json!({"name": "spare", "provider": "anthropic"});
    gateway.ok("POST", "/pools", spare).await;
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let mut watches = Vec::new();
    for pool in ["main", "spare"] {
        let request = proto::WatchPoolEventsRequest {
            pool_names: vec![pool.to_string()],
            ..Default::default()
        };
        watches.push((
            pool,
            client
                .watch_pool_events(request)
                .await
                .unwrap()
                .into_inner(),
        ));
    }
    gateway
        .ok("PUT", "/accounts/first", json!({"pool_name": "spare"}))
        .await;
    for (pool, mut watch) in watches {
        let event = next(&mut watch).await;
        assert_eq!(
            (event.kind(), event.pool_name(), event.account_id()),
            (Kind::AccountUpdated, pool, "first")
        );
    }
}

#[tokio::test]
async fn a_drain_ends_every_watch() {
    let gateway = Gateway::with_accounts().await;
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let request = proto::WatchPoolEventsRequest::default();
    let mut stream = client
        .watch_pool_events(request.clone())
        .await
        .unwrap()
        .into_inner();
    gateway.drain.begin_readiness_drain();
    let end = timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("an end in time");
    assert_eq!(end.unwrap_err().code(), Code::Unavailable);
    let status = client.watch_pool_events(request).await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
}

#[tokio::test]
async fn watchers_never_see_a_credential_from_a_provider_error() {
    let gateway = Gateway::with_accounts().await;
    let mut client = connect(&gateway.router, &[TOKEN]).await;
    let mut live = client
        .watch_pool_events(proto::WatchPoolEventsRequest::default())
        .await
        .unwrap()
        .into_inner();
    let reason = "429 for key sk-ant-api03-quoted-0123456789";
    let until = Utc::now() + TimeDelta::minutes(5);
    gateway
        .provider
        .pools
        .start_cooldown("first", until, reason)
        .unwrap();
    gateway.provider.runaway.record(BreakerRecord {
        reason: Some(reason.to_string()),
        ..breaker("app:bot")
    });
    for kind in [Kind::CooldownStarted, Kind::RunawayTripped] {
        let event = next(&mut live).await;
        assert_eq!(event.kind(), kind);
        assert_eq!(event.detail, "429 for key [REDACTED]");
    }

    let request = proto::WatchPoolEventsRequest {
        include_snapshot: true,
        ..Default::default()
    };
    let mut snapshot = client
        .watch_pool_events(request)
        .await
        .unwrap()
        .into_inner();
    let mut reasons = 0;
    for _ in 0..4 {
        let event = format!("{:?}", next(&mut snapshot).await);
        assert!(!event.contains("quoted"), "{event}");
        reasons += event.matches("429 for key [REDACTED]").count();
    }
    assert_eq!(reasons, 2, "one account and one breaker");
}
