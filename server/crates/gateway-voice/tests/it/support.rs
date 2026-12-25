//! A mock upstream, a budget guard that records everything, and a running gateway.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use gateway_core::{
    CredentialKind, DrainController, MetricsRegistry, ProviderKind, RequestAttribution, Track,
    UpstreamConfig,
};
use gateway_voice::{
    VoiceBill, VoiceBudgetGuard, VoiceBudgetSession, VoiceConfig, VoiceGateway, VoiceLimits,
    VoiceModality, VoiceRefusal, VoiceReport, VoiceRequest, VoiceRoute, VoiceUsage,
};
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};
use tokio_tungstenite::{client_async, WebSocketStream};

/// The key of the gateway. No client and no log may ever see it.
pub const KEY: &str = "sk-proj-gateway-key-0123456789";

/// Stops a test that would hang.
pub async fn soon<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .expect("the test hangs")
}

async fn serve(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    address.to_string()
}

/// A request that reached the mock upstream.
#[derive(Debug, Clone)]
pub struct Seen {
    pub target: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Seen {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map_or("", |value| value.to_str().unwrap())
    }
}

type Reply = Box<dyn Fn(&Seen) -> Response + Send + Sync>;

pub struct Mock {
    pub address: String,
    state: Arc<MockState>,
    sockets: AsyncMutex<mpsc::UnboundedReceiver<WebSocket>>,
}

struct MockState {
    reply: Reply,
    accepts_sockets: bool,
    seen: Mutex<Vec<Seen>>,
    sockets: mpsc::UnboundedSender<WebSocket>,
}

impl Mock {
    /// Answers HTTP requests.
    pub async fn http(reply: impl Fn(&Seen) -> Response + Send + Sync + 'static) -> Self {
        Self::start(Box::new(reply), false).await
    }

    /// Accepts WebSockets, and gives them to the test.
    pub async fn sockets() -> Self {
        let reply = |_: &Seen| StatusCode::IM_A_TEAPOT.into_response();
        Self::start(Box::new(reply), true).await
    }

    async fn start(reply: Reply, accepts_sockets: bool) -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(MockState {
            reply,
            accepts_sockets,
            seen: Mutex::default(),
            sockets: sender,
        });
        let router = Router::new()
            .fallback(answer)
            .with_state(Arc::clone(&state));
        Self {
            address: serve(router).await,
            state,
            sockets: AsyncMutex::new(receiver),
        }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// The only request that arrived.
    pub fn request(&self) -> Seen {
        let mut seen = self.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        seen.remove(0)
    }

    pub async fn accept(&self) -> WebSocket {
        soon(async { self.sockets.lock().await.recv().await.unwrap() }).await
    }

    /// An upstream that the gateway may reach on the loopback interface.
    pub fn upstream(&self, provider: ProviderKind) -> UpstreamConfig {
        upstream(provider, &format!("http://{}", self.address))
    }
}

async fn answer(State(mock): State<Arc<MockState>>, request: Request) -> Response {
    let (mut parts, body) = request.into_parts();
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &()).await;
    let seen = Seen {
        target: parts.uri.to_string(),
        headers: parts.headers,
        body: to_bytes(body, usize::MAX).await.unwrap(),
    };
    mock.seen.lock().unwrap().push(seen.clone());
    match upgrade {
        Ok(upgrade) if mock.accepts_sockets => {
            let sockets = mock.sockets.clone();
            upgrade.on_upgrade(|socket| async move {
                let _ = sockets.send(socket);
            })
        }
        _ => (mock.reply)(&seen),
    }
}

pub fn upstream(provider: ProviderKind, base_url: &str) -> UpstreamConfig {
    UpstreamConfig {
        name: provider.as_str().to_string(),
        provider,
        track: Track::DirectHttp,
        credential_kind: CredentialKind::Local,
        auth_mode: None,
        api_key: Some(KEY.to_string()),
        base_url: Some(base_url.to_string()),
        headers: Default::default(),
        enabled: true,
    }
}

pub fn answer_with(content_type: &str, body: impl Into<Body>) -> Response {
    ([("content-type", content_type)], body.into()).into_response()
}

pub fn chunked(content_type: &str, chunks: Vec<Vec<u8>>) -> Response {
    let chunks = chunks.into_iter().map(Ok::<_, io::Error>);
    let body = Body::from_stream(futures_util::stream::iter(chunks).then(|chunk| async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        chunk
    }));
    answer_with(content_type, body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub app: String,
    pub upstream: String,
    pub model: String,
    pub modality: VoiceModality,
    pub estimate: VoiceUsage,
    /// The guard can read what authentication added to the request.
    pub plan: Option<Plan>,
}

/// Stands in for the caps that app authentication adds to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan(pub u64);

type Refuses = Box<dyn Fn(&VoiceUsage) -> Option<VoiceRefusal> + Send + Sync>;

#[derive(Default)]
struct Record {
    opened: Vec<Opened>,
    covered: Vec<VoiceUsage>,
    settled: Vec<(String, VoiceReport)>,
    dropped: usize,
    stopped: Option<VoiceRefusal>,
    hangs: bool,
    settling_hangs: bool,
}

/// A budget guard with one rule, which records all calls.
pub struct Budget {
    refuses: Refuses,
    record: Arc<Mutex<Record>>,
}

pub fn cap_reached() -> VoiceRefusal {
    VoiceRefusal::Refused {
        code: "daily_cap_reached",
        message: "the app used its budget for this day".to_string(),
        retry_after_secs: Some(90),
    }
}

impl Budget {
    pub fn unlimited() -> Arc<Self> {
        Self::new(|_| None)
    }

    /// Refuses use for which `is_over` is true.
    pub fn capped(is_over: impl Fn(&VoiceUsage) -> bool + Send + Sync + 'static) -> Arc<Self> {
        Self::new(move |usage| is_over(usage).then(cap_reached))
    }

    pub fn new(
        refuses: impl Fn(&VoiceUsage) -> Option<VoiceRefusal> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            refuses: Box::new(refuses),
            record: Arc::default(),
        })
    }

    pub fn opened(&self) -> Vec<Opened> {
        self.record.lock().unwrap().opened.clone()
    }

    pub fn covered(&self) -> Vec<VoiceUsage> {
        self.record.lock().unwrap().covered.clone()
    }

    pub fn dropped(&self) -> usize {
        self.record.lock().unwrap().dropped
    }

    /// Trips the runaway breaker for all sessions.
    pub fn stop(&self, refusal: VoiceRefusal) {
        self.record.lock().unwrap().stopped = Some(refusal);
    }

    /// Stands in for a store that does not answer any more.
    pub fn hang(&self) {
        self.record.lock().unwrap().hangs = true;
    }

    /// Makes the store slow only when it records the use, or fast again.
    pub fn hang_settling(&self, hangs: bool) {
        self.record.lock().unwrap().settling_hangs = hangs;
    }

    async fn wait_if_it_hangs(&self) {
        let hangs = self.record.lock().unwrap().hangs;
        if hangs {
            std::future::pending::<()>().await;
        }
    }

    /// Waits until this many sessions have settled.
    pub fn settled_now(&self) -> usize {
        self.record.lock().unwrap().settled.len()
    }

    pub async fn settled(&self, count: usize) -> Vec<(String, VoiceReport)> {
        soon(async {
            loop {
                let settled = self.record.lock().unwrap().settled.clone();
                assert!(settled.len() <= count, "{settled:?}");
                if settled.len() == count {
                    return settled;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }

    /// What the only session used.
    pub async fn usage(&self) -> VoiceUsage {
        let (_, report) = self.settled(1).await.remove(0);
        match report.bill {
            VoiceBill::Usage(usage) => usage,
            other => panic!("{other:?}"),
        }
    }
}

struct Guard(Arc<Budget>);

struct Session {
    budget: Arc<Budget>,
    model: String,
    settled: bool,
}

#[async_trait]
impl VoiceBudgetGuard for Guard {
    async fn open(
        &self,
        request: VoiceRequest<'_>,
    ) -> Result<Box<dyn VoiceBudgetSession>, VoiceRefusal> {
        let budget = &self.0;
        budget.wait_if_it_hangs().await;
        if let Some(refusal) = (budget.refuses)(&request.estimate) {
            return Err(refusal);
        }
        budget.record.lock().unwrap().opened.push(Opened {
            app: request.attribution.app_name.clone(),
            upstream: request.upstream.to_string(),
            model: request.model.to_string(),
            modality: request.modality,
            estimate: request.estimate,
            plan: request.extensions.get::<Plan>().copied(),
        });
        Ok(Box::new(Session {
            budget: Arc::clone(budget),
            model: request.model.to_string(),
            settled: false,
        }))
    }
}

#[async_trait]
impl VoiceBudgetSession for Session {
    async fn cover(&mut self, total: &VoiceUsage) -> Result<(), VoiceRefusal> {
        self.budget.wait_if_it_hangs().await;
        match (self.budget.refuses)(total) {
            Some(refusal) => Err(refusal),
            None => {
                self.budget.record.lock().unwrap().covered.push(*total);
                Ok(())
            }
        }
    }

    fn stopped(&self) -> Option<VoiceRefusal> {
        self.budget.record.lock().unwrap().stopped.clone()
    }

    async fn settle(mut self: Box<Self>, report: VoiceReport) {
        while self.budget.record.lock().unwrap().settling_hangs {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.settled = true;
        let mut record = self.budget.record.lock().unwrap();
        record.settled.push((self.model.clone(), report));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.settled {
            self.budget.record.lock().unwrap().dropped += 1;
        }
    }
}

pub const LIMITS: VoiceLimits = VoiceLimits {
    max_request_bytes: 10_000,
    max_upload_bytes: 200_000,
    max_response_bytes: 200_000,
    max_frame_bytes: 200_000,
    max_message_bytes: 200_000,
    max_concurrent: 10,
    max_concurrent_per_app: 5,
    connect_timeout_secs: 2,
    response_timeout_secs: 2,
    idle_timeout_secs: 5,
    request_timeout_secs: 5,
    max_session_secs: 60,
    max_messages_per_second: 1_000,
    budget_step_secs: 1,
};

pub struct Gateway {
    pub address: String,
    pub drain: DrainController,
    pub metrics: Arc<MetricsRegistry>,
}

/// A gateway where every model name goes to the first upstream that supports the request.
pub async fn gateway(upstreams: &[UpstreamConfig], budget: &Arc<Budget>) -> Gateway {
    gateway_with(upstreams, budget, LIMITS, "*").await
}

pub async fn gateway_with(
    upstreams: &[UpstreamConfig],
    budget: &Arc<Budget>,
    limits: VoiceLimits,
    models: &str,
) -> Gateway {
    capture_logs();
    let drain = DrainController::new(Duration::ZERO, Duration::from_secs(5), 7);
    let metrics = Arc::new(MetricsRegistry::new());
    let route = |upstream: &UpstreamConfig| VoiceRoute {
        models: models.split(',').map(str::to_string).collect(),
        upstream: upstream.name.clone(),
    };
    let voice = VoiceGateway::new(
        VoiceConfig {
            limits,
            routes: upstreams.iter().map(route).collect(),
            public_headers: Vec::new(),
            allow_local_upstreams_for_tests: true,
        },
        upstreams,
        Arc::new(Guard(Arc::clone(budget))),
        drain.clone(),
        Arc::clone(&metrics),
    )
    .unwrap();
    let router = voice.router().layer(from_fn(authenticate));
    Gateway {
        address: serve(router).await,
        drain,
        metrics,
    }
}

/// Stands in for the app authentication of the server.
async fn authenticate(mut request: Request, next: Next) -> Response {
    let app = request.headers().get("x-test-app");
    let app = app.map_or("app", |app| app.to_str().unwrap()).to_string();
    if app != "nobody" {
        let attribution =
            RequestAttribution::from_raw_headers(app, None, None, None, None).unwrap();
        request.extensions_mut().insert(attribution);
        request.extensions_mut().insert(Plan(42));
    }
    next.run(request).await
}

pub type Client = WebSocketStream<TcpStream>;

impl Gateway {
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        static HTTP: OnceLock<reqwest::Client> = OnceLock::new();
        // Each test has a runtime of its own, so connections must not outlive a request.
        let http = HTTP.get_or_init(|| {
            let builder = reqwest::Client::builder().pool_max_idle_per_host(0);
            builder.no_proxy().build().unwrap()
        });
        http.post(self.url(path))
    }

    pub async fn connect(&self, target: &str) -> Client {
        self.connect_with(target, &[]).await.unwrap()
    }

    /// Opens a WebSocket. An error has the HTTP status and the error code.
    pub async fn connect_with(
        &self,
        target: &str,
        headers: &[(&'static str, &str)],
    ) -> Result<Client, (u16, String)> {
        let url = format!("ws://{}{target}", self.address);
        let mut request = url.into_client_request().unwrap();
        for (name, value) in headers {
            request.headers_mut().insert(*name, value.parse().unwrap());
        }
        let stream = TcpStream::connect(&self.address).await.unwrap();
        match soon(client_async(request, stream)).await {
            Ok((client, _)) => Ok(client),
            Err(SocketError::Http(response)) => {
                let status = response.status().as_u16();
                let body = response.into_body().unwrap_or_default();
                let body: Value = serde_json::from_slice(&body).unwrap_or_default();
                Err((status, body["error"].as_str().unwrap_or("").to_string()))
            }
            Err(other) => panic!("{other}"),
        }
    }
}

pub async fn send(client: &mut Client, message: Value) {
    let message = Message::text(message.to_string());
    client.send(message).await.unwrap();
}

/// Reads until the gateway closes. Returns the messages before, the close code and the reason.
pub async fn closed(client: &mut Client) -> (Vec<Message>, u16, String) {
    let mut messages = Vec::new();
    soon(async {
        loop {
            match client.next().await {
                Some(Ok(Message::Close(Some(frame)))) => {
                    return (messages, frame.code.into(), frame.reason.to_string());
                }
                Some(Ok(message)) => messages.push(message),
                other => panic!("no close frame, but {other:?} after {messages:?}"),
            }
        }
    })
    .await
}

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;

impl io::Write for LogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        tracing_subscriber::fmt()
            // The WebSocket library writes whole frames below this level.
            .with_env_filter("info,gateway_voice=trace")
            .with_ansi(false)
            .with_writer(|| LogWriter)
            .init();
    });
}

/// The logs of all tests in this process so far.
pub fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}
