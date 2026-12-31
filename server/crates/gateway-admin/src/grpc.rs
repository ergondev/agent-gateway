//! gRPC Admin service. It converts between `admin.proto` and the shared service layer.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use chrono::{DateTime, Utc};
use gateway_core::{CredentialKind, Track};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, interval_at, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::service::Interceptor;
use tonic::{Request, Response, Status};

use crate::auth::{AdminAuth, AuthFailure};
use crate::dry_run::{CheckStatus, DryRunRequest, RouteInspection, RouteOutcome};
use crate::error::AdminError;
use crate::events::{PoolEvent, PoolEventKind};
use crate::model::{
    Account, AccountCounts, AccountStatus, App, AuthClass, Breaker, GatewayStatus, LedgerRow,
    Overview, Pool, PoolStatus, ReplicaScope, ReplicaSummary, UsageDimension, UsageFilter,
    UsageTotals,
};
use crate::provider::SkipReason;
use crate::service::AdminService;

/// Types and stubs generated from `server/proto/admin.proto`.
pub mod proto {
    tonic::include_proto!("agentgateway.admin.v1");

    impl std::fmt::Debug for RotateAppTokenResponse {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RotateAppTokenResponse")
                .field("app_name", &self.app_name)
                .field("token", &"[REDACTED]")
                .field("overlap_secs", &self.overlap_secs)
                .field("previous_expires_at", &self.previous_expires_at)
                .finish()
        }
    }
}

use proto::admin_service_server::AdminService as AdminRpc;

/// Messages that wait for a slow watcher before the event bus starts to buffer.
const WATCH_BUFFER: usize = 32;
/// Quiet streams send a heartbeat, because proxies cut streams that stay idle for minutes.
const HEARTBEAT: Duration = Duration::from_secs(30);
/// `DrainController` has no wake-up for a phase change, so each watch looks at this rate.
const DRAIN_POLL: Duration = Duration::from_millis(250);

/// Refuses every call without the admin bearer token.
#[derive(Clone)]
pub struct AdminInterceptor(pub(crate) AdminAuth);

impl Interceptor for AdminInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let values = request.metadata().get_all("authorization");
        match self.0.check(values.iter().map(|v| v.to_str().ok())) {
            Ok(()) => Ok(request),
            Err(failure) => Err(match failure {
                AuthFailure::DuplicateHeader => Status::invalid_argument(failure.message()),
                AuthFailure::NotConfigured => Status::failed_precondition(failure.message()),
                AuthFailure::Unauthorized => Status::unauthenticated(failure.message()),
                AuthFailure::CsrfInvalid | AuthFailure::OriginMismatch | AuthFailure::Forbidden => {
                    Status::permission_denied(failure.message())
                }
                AuthFailure::StoreUnavailable => Status::unavailable(failure.message()),
            }),
        }
    }
}

impl From<AdminError> for Status {
    fn from(err: AdminError) -> Self {
        err.log();
        let message = err.public_message();
        match err {
            AdminError::Invalid { .. } => Self::invalid_argument(message),
            AdminError::NotFound(_) => Self::not_found(message),
            AdminError::Conflict(_) => Self::failed_precondition(message),
            AdminError::NotSupported(_) => Self::unimplemented(message),
            AdminError::Unavailable(_) | AdminError::ServiceUnavailable { .. } => {
                Self::unavailable(message)
            }
            AdminError::TooManyRequests { .. } => Self::resource_exhausted(message),
            AdminError::BadGateway(_) => Self::unavailable(message),
            AdminError::Backend(_) => Self::internal(message),
        }
    }
}

/// Stream wrapper that guarantees `Status::unavailable` is delivered on drain,
/// even when the internal event channel buffer is completely full.
pub struct WatchPoolEventsStream {
    inner: ReceiverStream<Result<proto::PoolEvent, Status>>,
    drained: watch::Receiver<bool>,
    ended: bool,
}

impl Stream for WatchPoolEventsStream {
    type Item = Result<proto::PoolEvent, Status>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        if *this.drained.borrow() {
            this.ended = true;
            return Poll::Ready(Some(Err(draining())));
        }
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(None) if *this.drained.borrow() => {
                this.ended = true;
                Poll::Ready(Some(Err(draining())))
            }
            Poll::Ready(item) => Poll::Ready(item),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Implementation of `agentgateway.admin.v1.AdminService`.
pub struct GrpcAdmin(pub(crate) Arc<AdminService>);

#[tonic::async_trait]
impl AdminRpc for GrpcAdmin {
    type WatchPoolEventsStream = WatchPoolEventsStream;

    async fn get_overview(
        &self,
        _request: Request<proto::GetOverviewRequest>,
    ) -> Result<Response<proto::GetOverviewResponse>, Status> {
        Ok(Response::new(self.0.overview().await?.into()))
    }

    async fn inspect_dry_run_route(
        &self,
        request: Request<proto::InspectDryRunRouteRequest>,
    ) -> Result<Response<proto::InspectDryRunRouteResponse>, Status> {
        let request = request.into_inner();
        let track = match enum_value(request.track, "track")? {
            proto::Track::Unspecified => None,
            proto::Track::DirectHttp => Some(Track::DirectHttp),
            proto::Track::OauthOfficialSdkCli => Some(Track::OAuthOfficialSdkCli),
        };
        let inspection = self
            .0
            .inspect_route(DryRunRequest {
                app_name: request.app_name,
                provider: request.provider,
                model: request.model,
                pool_name: request.pool_name,
                track,
                session_id: request.session_id,
            })
            .await?;
        Ok(Response::new(inspection.into()))
    }

    async fn list_pools(
        &self,
        request: Request<proto::ListPoolsRequest>,
    ) -> Result<Response<proto::ListPoolsResponse>, Status> {
        let request = request.into_inner();
        let pools = self.0.list_pools(request.provider.as_deref()).await?;
        Ok(Response::new(proto::ListPoolsResponse {
            pools: pools.into_iter().map(Into::into).collect(),
        }))
    }

    async fn list_accounts(
        &self,
        request: Request<proto::ListAccountsRequest>,
    ) -> Result<Response<proto::ListAccountsResponse>, Status> {
        let request = request.into_inner();
        let status = match enum_value(request.status, "status")? {
            proto::AccountStatus::Unspecified => None,
            proto::AccountStatus::Available => Some(AccountStatus::Available),
            proto::AccountStatus::CoolingDown => Some(AccountStatus::CoolingDown),
            proto::AccountStatus::Reserved => Some(AccountStatus::Reserved),
            proto::AccountStatus::MissingCredentials => Some(AccountStatus::MissingCredentials),
            proto::AccountStatus::Disabled => Some(AccountStatus::Disabled),
        };
        let accounts = self
            .0
            .list_accounts(
                request.provider.as_deref(),
                request.pool_name.as_deref(),
                status,
            )
            .await?;
        Ok(Response::new(proto::ListAccountsResponse {
            accounts: accounts.into_iter().map(Into::into).collect(),
        }))
    }

    async fn list_apps(
        &self,
        _request: Request<proto::ListAppsRequest>,
    ) -> Result<Response<proto::ListAppsResponse>, Status> {
        let apps = self.0.list_apps().await?;
        Ok(Response::new(proto::ListAppsResponse {
            apps: apps.into_iter().map(Into::into).collect(),
        }))
    }

    async fn get_app(
        &self,
        request: Request<proto::GetAppRequest>,
    ) -> Result<Response<proto::App>, Status> {
        let app = self.0.get_app(&request.into_inner().app_name).await?;
        Ok(Response::new(app.into()))
    }

    async fn rotate_app_token(
        &self,
        request: Request<proto::RotateAppTokenRequest>,
    ) -> Result<Response<proto::RotateAppTokenResponse>, Status> {
        let request = request.into_inner();
        let change = self
            .0
            .rotate_app_token(&request.app_name, request.overlap_secs, request.force)
            .await?;
        Ok(Response::new(proto::RotateAppTokenResponse {
            app_name: change.app.app_name,
            token: change.token.unwrap_or_default(),
            overlap_secs: change.overlap_secs,
            previous_expires_at: change.app.previous_expires_at.map(timestamp),
        }))
    }

    async fn query_usage(
        &self,
        request: Request<proto::QueryUsageRequest>,
    ) -> Result<Response<proto::QueryUsageResponse>, Status> {
        use proto::UsageDimension as Dimension;
        let request = request.into_inner();
        let group_by = match enum_value(request.group_by, "group_by")? {
            Dimension::Unspecified => None,
            Dimension::App => Some(UsageDimension::App),
            Dimension::Project => Some(UsageDimension::Project),
            Dimension::Issue => Some(UsageDimension::Issue),
            Dimension::Agent => Some(UsageDimension::Agent),
            Dimension::Provider => Some(UsageDimension::Provider),
            Dimension::Model => Some(UsageDimension::Model),
            Dimension::Account => Some(UsageDimension::Account),
            Dimension::Modality => Some(UsageDimension::Modality),
            Dimension::Day => Some(UsageDimension::Day),
        };
        let filter = usage_filter(request.filter.unwrap_or_default())?;
        let summary = self.0.usage_summary(&filter, group_by).await?;

        let mut response = proto::QueryUsageResponse {
            totals: Some(summary.totals.into()),
            groups: summary
                .groups
                .into_iter()
                .map(|group| proto::UsageGroup {
                    key: group.key,
                    totals: Some(group.totals.into()),
                })
                .collect(),
            ..Default::default()
        };
        if request.ledger_page_size > 0 {
            let cursor = Some(request.ledger_page_token.as_str()).filter(|token| !token.is_empty());
            let page = self
                .0
                .usage_ledger(&filter, request.ledger_page_size, cursor)
                .await?;
            response.ledger = page.rows.into_iter().map(Into::into).collect();
            response.next_ledger_page_token =
                page.next.map(|next| next.to_string()).unwrap_or_default();
        }
        Ok(Response::new(response))
    }

    async fn watch_pool_events(
        &self,
        request: Request<proto::WatchPoolEventsRequest>,
    ) -> Result<Response<Self::WatchPoolEventsStream>, Status> {
        let request = request.into_inner();
        if self.0.is_draining() {
            return Err(draining());
        }
        // Subscribe before the snapshot, so no change falls between the two.
        let events = self.0.subscribe();
        let snapshot = if request.include_snapshot {
            self.snapshot(&request.pool_names).await?
        } else {
            Vec::new()
        };

        let (sender, receiver) = mpsc::channel(WATCH_BUFFER);
        let (drain_tx, drain_rx) = watch::channel(false);
        let service = Arc::clone(&self.0);
        tokio::spawn(async move {
            tokio::select! {
                () = forward(snapshot, events, &request.pool_names, &sender) => {}
                () = sender.closed() => {}
                () = until_draining(&service) => {
                    // Signal drain out-of-band so even a full channel buffer yields UNAVAILABLE.
                    drain_tx.send_replace(true);
                    let _ = sender.try_send(Err(draining()));
                }
            }
        });
        Ok(Response::new(WatchPoolEventsStream {
            inner: ReceiverStream::new(receiver),
            drained: drain_rx,
            ended: false,
        }))
    }

    async fn list_runaway_breakers(
        &self,
        request: Request<proto::ListRunawayBreakersRequest>,
    ) -> Result<Response<proto::ListRunawayBreakersResponse>, Status> {
        let req = request.into_inner();
        let mut breakers = self.0.list_breakers().await?;
        if let Some(wanted) = req.tripped {
            breakers.retain(|breaker| breaker.tripped == wanted);
        }
        Ok(Response::new(proto::ListRunawayBreakersResponse {
            breakers: breakers.into_iter().map(Into::into).collect(),
        }))
    }

    async fn trip_runaway_breaker(
        &self,
        request: Request<proto::TripRunawayBreakerRequest>,
    ) -> Result<Response<proto::TripRunawayBreakerResponse>, Status> {
        let req = request.into_inner();
        let breaker = self
            .0
            .trip_breaker(&req.scope_key, req.duration_secs, req.reason.as_deref())
            .await?;
        Ok(Response::new(proto::TripRunawayBreakerResponse {
            breaker: Some(breaker.into()),
        }))
    }

    async fn reset_runaway_breaker(
        &self,
        request: Request<proto::ResetRunawayBreakerRequest>,
    ) -> Result<Response<proto::ResetRunawayBreakerResponse>, Status> {
        let req = request.into_inner();
        self.0.reset_breaker(&req.scope_key).await?;
        Ok(Response::new(proto::ResetRunawayBreakerResponse {
            scope_key: req.scope_key,
            reset: true,
        }))
    }
}

impl GrpcAdmin {
    async fn snapshot(&self, pool_names: &[String]) -> Result<Vec<proto::PoolEvent>, Status> {
        use proto::pool_event::State;
        let wanted = |name: &str| pool_names.is_empty() || pool_names.iter().any(|p| p == name);
        let mut events = Vec::new();

        let directory = supported(self.0.directory().await)?;
        let (pools, accounts) = directory.unwrap_or_default();
        for pool in pools.into_iter().filter(|p| wanted(&p.record.name)) {
            events.push(proto::PoolEvent {
                pool_name: Some(pool.record.name.clone()),
                state: Some(State::Pool(pool.into())),
                ..Default::default()
            });
        }
        for account in accounts.into_iter().filter(|a| wanted(&a.record.pool_name)) {
            events.push(proto::PoolEvent {
                pool_name: Some(account.record.pool_name.clone()),
                account_id: Some(account.record.id.clone()),
                state: Some(State::Account(account.into())),
                ..Default::default()
            });
        }
        if pool_names.is_empty() {
            let breakers = supported(self.0.list_breakers().await)?.unwrap_or_default();
            for breaker in breakers.into_iter().filter(|breaker| breaker.tripped) {
                events.push(proto::PoolEvent {
                    scope_key: Some(breaker.record.scope_key.clone()),
                    state: Some(State::Breaker(breaker.into())),
                    ..Default::default()
                });
            }
        }
        let now = Some(timestamp(Utc::now()));
        for event in &mut events {
            event.kind = proto::PoolEventKind::Snapshot.into();
            event.occurred_at = now;
        }
        Ok(events)
    }
}

/// A missing backend has no state to show.
fn supported<T>(result: Result<T, AdminError>) -> Result<Option<T>, Status> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(AdminError::NotSupported(_)) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn draining() -> Status {
    Status::unavailable("this replica is draining; reconnect to reach another one")
}

async fn until_draining(service: &AdminService) {
    let mut ticks = interval(DRAIN_POLL);
    while !service.is_draining() {
        ticks.tick().await;
    }
}

/// Sends the snapshot and then live events, until the watcher leaves or the bus closes.
async fn forward(
    snapshot: Vec<proto::PoolEvent>,
    mut events: broadcast::Receiver<PoolEvent>,
    pool_names: &[String],
    sender: &mpsc::Sender<Result<proto::PoolEvent, Status>>,
) {
    let wanted = |event: &PoolEvent| {
        pool_names.is_empty()
            || event
                .pool_name
                .as_ref()
                .is_some_and(|name| pool_names.contains(name))
    };
    let mut heartbeat = interval_at(Instant::now() + HEARTBEAT, HEARTBEAT);
    for event in snapshot {
        if sender.send(Ok(event)).await.is_err() {
            return;
        }
    }
    loop {
        let event = tokio::select! {
            received = events.recv() => match received {
                Ok(event) if wanted(&event) => event.into(),
                Ok(_) => continue,
                Err(RecvError::Lagged(missed)) => stream_notice(
                    proto::PoolEventKind::EventsDropped,
                    format!("missed events: {missed}; start a new watch to get current state"),
                ),
                Err(RecvError::Closed) => return,
            },
            _ = heartbeat.tick() => stream_notice(proto::PoolEventKind::Heartbeat, String::new()),
        };
        if sender.send(Ok(event)).await.is_err() {
            return;
        }
        // Only a quiet stream needs a heartbeat.
        heartbeat.reset();
    }
}

fn stream_notice(kind: proto::PoolEventKind, detail: String) -> proto::PoolEvent {
    proto::PoolEvent {
        kind: kind.into(),
        occurred_at: Some(timestamp(Utc::now())),
        detail,
        ..Default::default()
    }
}

// ---------------------------------------------------------------- Conversions

fn enum_value<T: TryFrom<i32>>(value: i32, field: &str) -> Result<T, Status> {
    T::try_from(value)
        .map_err(|_| Status::invalid_argument(format!("unknown value {value} for {field}")))
}

impl From<App> for proto::App {
    fn from(app: App) -> Self {
        Self {
            app_name: app.app_name,
            model_policy_mode: app.model_policy_mode.as_str().to_string(),
            allowed_models: app.allowed_models,
            daily_token_cap: app.daily_token_cap,
            daily_usd_micros_cap: app.daily_usd_micros_cap,
            default_project: app.default_project,
            require_explicit_project: app.require_explicit_project,
            enabled: app.enabled,
            has_previous_token: app.has_previous_token,
            previous_expires_at: app.previous_expires_at.map(timestamp),
            created_at: Some(timestamp(app.created_at)),
            updated_at: Some(timestamp(app.updated_at)),
        }
    }
}

fn timestamp(at: DateTime<Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: at.timestamp(),
        nanos: at.timestamp_subsec_nanos() as i32,
    }
}

fn datetime(
    at: Option<prost_types::Timestamp>,
    field: &str,
) -> Result<Option<DateTime<Utc>>, Status> {
    at.map(|at| {
        u32::try_from(at.nanos)
            .ok()
            .and_then(|nanos| DateTime::from_timestamp(at.seconds, nanos))
            .ok_or_else(|| Status::invalid_argument(format!("{field} is not a valid time")))
    })
    .transpose()
}

fn usage_filter(filter: proto::UsageFilter) -> Result<UsageFilter, Status> {
    Ok(UsageFilter {
        app: filter.app,
        project: filter.project,
        issue: filter.issue,
        agent: filter.agent,
        provider: filter.provider,
        model: filter.model,
        account: filter.account,
        modality: filter.modality,
        since: datetime(filter.since, "since")?,
        until: datetime(filter.until, "until")?,
    })
}

impl From<Track> for proto::Track {
    fn from(track: Track) -> Self {
        match track {
            Track::DirectHttp => Self::DirectHttp,
            Track::OAuthOfficialSdkCli => Self::OauthOfficialSdkCli,
        }
    }
}

impl From<CredentialKind> for proto::CredentialKind {
    fn from(kind: CredentialKind) -> Self {
        match kind {
            CredentialKind::ApiKey => Self::ApiKey,
            CredentialKind::Local => Self::Local,
            CredentialKind::AiCloudSso => Self::AiCloudSso,
            CredentialKind::OAuth => Self::Oauth,
            CredentialKind::None => Self::None,
        }
    }
}

impl From<AuthClass> for proto::AuthClass {
    fn from(class: AuthClass) -> Self {
        match class {
            AuthClass::ClassA => Self::A,
            AuthClass::ClassB => Self::B,
            AuthClass::CloudSso => Self::CloudSso,
            AuthClass::Local => Self::Local,
        }
    }
}

impl From<AccountStatus> for proto::AccountStatus {
    fn from(status: AccountStatus) -> Self {
        match status {
            AccountStatus::Available => Self::Available,
            AccountStatus::CoolingDown => Self::CoolingDown,
            AccountStatus::Reserved => Self::Reserved,
            AccountStatus::MissingCredentials => Self::MissingCredentials,
            AccountStatus::Disabled => Self::Disabled,
        }
    }
}

impl From<PoolStatus> for proto::PoolStatus {
    fn from(status: PoolStatus) -> Self {
        match status {
            PoolStatus::Healthy => Self::Healthy,
            PoolStatus::Degraded => Self::Degraded,
            PoolStatus::Exhausted => Self::Exhausted,
            PoolStatus::Empty => Self::Empty,
            PoolStatus::Disabled => Self::Disabled,
        }
    }
}

impl From<GatewayStatus> for proto::GatewayStatus {
    fn from(status: GatewayStatus) -> Self {
        match status {
            GatewayStatus::Ok => Self::Ok,
            GatewayStatus::Degraded => Self::Degraded,
            GatewayStatus::Draining => Self::Draining,
            GatewayStatus::Stopped => Self::Stopped,
        }
    }
}

impl From<Account> for proto::Account {
    fn from(account: Account) -> Self {
        let record = account.record;
        Self {
            id: record.id,
            provider: record.provider,
            track: proto::Track::from(record.track).into(),
            credential_kind: proto::CredentialKind::from(record.credential_kind).into(),
            auth_class: proto::AuthClass::from(account.auth_class).into(),
            pool_name: record.pool_name,
            priority: record.priority,
            enabled: record.enabled,
            status: proto::AccountStatus::from(account.status).into(),
            has_credentials: record.has_credentials,
            cooldown_until: record.cooldown_until.map(timestamp),
            cooldown_reason: record.cooldown_reason,
            quota_windows: record
                .quota_windows
                .into_iter()
                .map(|window| proto::QuotaWindow {
                    name: window.name,
                    used_pct: window.used_pct,
                    resets_at: window.resets_at.map(timestamp),
                })
                .collect(),
            last_used_at: record.last_used_at.map(timestamp),
            created_at: Some(timestamp(record.created_at)),
            updated_at: Some(timestamp(record.updated_at)),
        }
    }
}

impl From<AccountCounts> for proto::AccountCounts {
    fn from(counts: AccountCounts) -> Self {
        Self {
            total: counts.total,
            available: counts.available,
            cooling_down: counts.cooling_down,
            reserved: counts.reserved,
            missing_credentials: counts.missing_credentials,
            disabled: counts.disabled,
        }
    }
}

impl From<Pool> for proto::Pool {
    fn from(pool: Pool) -> Self {
        let record = pool.record;
        Self {
            name: record.name,
            provider: record.provider,
            strategy: record.strategy,
            reserve_threshold_pct: record.reserve_threshold_pct,
            enabled: record.enabled,
            status: proto::PoolStatus::from(pool.status).into(),
            accounts: Some(pool.accounts.into()),
            next_available_at: pool.next_available_at.map(timestamp),
            created_at: Some(timestamp(record.created_at)),
            updated_at: Some(timestamp(record.updated_at)),
        }
    }
}

impl From<Breaker> for proto::RunawayBreaker {
    fn from(breaker: Breaker) -> Self {
        let record = breaker.record;
        Self {
            scope_key: record.scope_key,
            app_name: record.app_name,
            tripped: breaker.tripped,
            tripped_until: record.tripped_until.map(timestamp),
            reason: record.reason,
            window_start: Some(timestamp(record.window_start)),
            request_count: record.request_count,
            token_count: record.token_count,
            error_streak: record.error_streak,
            updated_at: Some(timestamp(record.updated_at)),
        }
    }
}

impl From<UsageTotals> for proto::UsageTotals {
    fn from(totals: UsageTotals) -> Self {
        Self {
            requests: totals.requests,
            input_tokens: totals.input_tokens,
            output_tokens: totals.output_tokens,
            cached_tokens: totals.cached_tokens,
            total_tokens: totals.total_tokens,
            cost_usd_micros: totals.cost_usd_micros,
        }
    }
}

impl From<LedgerRow> for proto::LedgerRow {
    fn from(row: LedgerRow) -> Self {
        Self {
            id: row.id,
            occurred_at: Some(timestamp(row.occurred_at)),
            app_name: row.app_name,
            project_id: row.project_id,
            issue_id: row.issue_id,
            agent_id: row.agent_id,
            session_id: row.session_id,
            provider: row.provider,
            model: row.model,
            account_id: row.account_id,
            track: row.track,
            modality: row.modality,
            input_tokens: row.input_tokens,
            output_tokens: row.output_tokens,
            cached_tokens: row.cached_tokens,
            cost_usd_micros: row.cost_usd_micros,
            status_code: row.status_code,
            latency_ms: row.latency_ms,
        }
    }
}

impl From<ReplicaSummary> for proto::ReplicaSummary {
    fn from(replicas: ReplicaSummary) -> Self {
        let scope = match replicas.scope {
            ReplicaScope::Local => proto::ReplicaScope::Local,
            ReplicaScope::Cluster => proto::ReplicaScope::Cluster,
        };
        Self {
            scope: scope.into(),
            total: replicas.total,
            serving: replicas.serving,
            draining: replicas.draining,
            items: replicas
                .items
                .into_iter()
                .map(|replica| proto::Replica {
                    id: replica.id,
                    phase: replica.phase,
                    ready: replica.ready,
                    inflight_requests: replica.inflight_requests,
                    version: replica.version,
                    started_at: Some(timestamp(replica.started_at)),
                })
                .collect(),
        }
    }
}

impl From<Overview> for proto::GetOverviewResponse {
    fn from(overview: Overview) -> Self {
        Self {
            status: proto::GatewayStatus::from(overview.status).into(),
            status_reasons: overview.status_reasons,
            version: overview.version,
            generated_at: Some(timestamp(overview.generated_at)),
            replicas: overview.replicas.map(Into::into),
            accounts: overview.accounts.map(Into::into),
            pools: overview.pools.map(|pools| proto::PoolTotals {
                total: pools.total,
                healthy: pools.healthy,
                degraded: pools.degraded,
                exhausted: pools.exhausted,
                empty: pools.empty,
                disabled: pools.disabled,
            }),
            apps: overview.apps.map(|apps| proto::AppTotals {
                total: apps.total,
                enabled: apps.enabled,
                rotating: apps.rotating,
            }),
            today: overview.today.map(|today| proto::DailyUsage {
                ict_date: today.ict_date.to_string(),
                window_start: Some(timestamp(today.window_start)),
                window_end: Some(timestamp(today.window_end)),
                totals: Some(today.totals.into()),
            }),
            runaway: overview.runaway.map(|runaway| proto::RunawayTotals {
                tracked: runaway.tracked,
                tripped: runaway.tripped,
            }),
        }
    }
}

impl From<SkipReason> for proto::SkipReason {
    fn from(reason: SkipReason) -> Self {
        match reason {
            SkipReason::PoolDisabled => Self::PoolDisabled,
            SkipReason::AccountDisabled => Self::AccountDisabled,
            SkipReason::CoolingDown => Self::CoolingDown,
            SkipReason::QuotaReserved => Self::QuotaReserved,
            SkipReason::MissingCredentials => Self::MissingCredentials,
            SkipReason::TrackMismatch => Self::TrackMismatch,
        }
    }
}

impl From<RouteInspection> for proto::InspectDryRunRouteResponse {
    fn from(inspection: RouteInspection) -> Self {
        let outcome = match inspection.outcome {
            RouteOutcome::Routable => proto::RouteOutcome::Routable,
            RouteOutcome::Rejected => proto::RouteOutcome::Rejected,
            RouteOutcome::NoCapacity => proto::RouteOutcome::NoCapacity,
        };
        Self {
            outcome: outcome.into(),
            summary: inspection.summary,
            selected: inspection.selected.map(|route| proto::SelectedRoute {
                account_id: route.account_id,
                pool_name: route.pool_name,
                provider: route.provider,
                track: proto::Track::from(route.track).into(),
                reason: route.reason,
            }),
            checks: inspection
                .checks
                .into_iter()
                .map(|check| proto::RouteCheck {
                    name: check.name.to_string(),
                    status: match check.status {
                        CheckStatus::Pass => proto::CheckStatus::Pass,
                        CheckStatus::Fail => proto::CheckStatus::Fail,
                        CheckStatus::Skipped => proto::CheckStatus::Skipped,
                    }
                    .into(),
                    detail: check.detail,
                })
                .collect(),
            candidates: inspection
                .candidates
                .into_iter()
                .map(|candidate| proto::RouteCandidate {
                    account_id: candidate.account_id,
                    pool_name: candidate.pool_name,
                    provider: candidate.provider,
                    track: proto::Track::from(candidate.track).into(),
                    priority: candidate.priority,
                    eligible: candidate.eligible,
                    selected: candidate.selected,
                    skip_reasons: candidate
                        .skip_reasons
                        .into_iter()
                        .map(|reason| proto::SkipReason::from(reason).into())
                        .collect(),
                    cooldown_until: candidate.cooldown_until.map(timestamp),
                })
                .collect(),
            evaluated_at: Some(timestamp(inspection.evaluated_at)),
        }
    }
}

impl From<PoolEvent> for proto::PoolEvent {
    fn from(event: PoolEvent) -> Self {
        let kind = match event.kind {
            PoolEventKind::PoolCreated => proto::PoolEventKind::PoolCreated,
            PoolEventKind::PoolUpdated => proto::PoolEventKind::PoolUpdated,
            PoolEventKind::PoolDeleted => proto::PoolEventKind::PoolDeleted,
            PoolEventKind::AccountCreated => proto::PoolEventKind::AccountCreated,
            PoolEventKind::AccountUpdated => proto::PoolEventKind::AccountUpdated,
            PoolEventKind::AccountDeleted => proto::PoolEventKind::AccountDeleted,
            PoolEventKind::AccountEnabled => proto::PoolEventKind::AccountEnabled,
            PoolEventKind::AccountDisabled => proto::PoolEventKind::AccountDisabled,
            PoolEventKind::CooldownStarted => proto::PoolEventKind::CooldownStarted,
            PoolEventKind::CooldownCleared => proto::PoolEventKind::CooldownCleared,
            PoolEventKind::RunawayTripped => proto::PoolEventKind::RunawayTripped,
            PoolEventKind::RunawayReset => proto::PoolEventKind::RunawayReset,
        };
        Self {
            sequence: event.sequence,
            occurred_at: Some(timestamp(event.occurred_at)),
            kind: kind.into(),
            pool_name: event.pool_name,
            account_id: event.account_id,
            scope_key: event.scope_key,
            detail: event.detail,
            until: event.until.map(timestamp),
            state: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::PoolEventBus;

    async fn first_message(bus: &PoolEventBus, published: usize) -> proto::PoolEvent {
        let events = bus.subscribe();
        for _ in 0..published {
            bus.publish(PoolEvent::new(PoolEventKind::PoolUpdated, "").pool("main"));
        }
        let (sender, mut receiver) = mpsc::channel(1);
        tokio::select! {
            () = forward(Vec::new(), events, &[], &sender) => unreachable!("the bus is open"),
            message = receiver.recv() => message.unwrap().unwrap(),
        }
    }

    #[tokio::test]
    async fn a_watcher_that_falls_behind_is_told() {
        let event = first_message(&PoolEventBus::default(), 1030).await;
        assert_eq!(event.kind(), proto::PoolEventKind::EventsDropped);
        assert!(
            event.detail.contains("missed events: 6"),
            "{}",
            event.detail
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_watch_sends_heartbeats() {
        let start = Instant::now();
        let event = first_message(&PoolEventBus::default(), 0).await;
        assert_eq!(event.kind(), proto::PoolEventKind::Heartbeat);
        assert_eq!(start.elapsed(), HEARTBEAT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_watch_sends_no_heartbeats() {
        let bus = PoolEventBus::default();
        let events = bus.subscribe();
        let (sender, mut receiver) = mpsc::channel(1);
        tokio::spawn(async move { forward(Vec::new(), events, &[], &sender).await });
        for _ in 0..3 {
            tokio::time::sleep(HEARTBEAT * 2 / 3).await;
            bus.publish(PoolEvent::new(PoolEventKind::PoolUpdated, "").pool("main"));
            let event = receiver.recv().await.unwrap().unwrap();
            assert_eq!(event.kind(), proto::PoolEventKind::PoolUpdated);
        }
    }
}
