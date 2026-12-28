//! The WebSocket relay for live sessions.
//!
//! The relay reads each frame before it forwards it: it checks the frame, measures it, and asks the
//! budget of the app. So the frame that would go over a cap never leaves the gateway.

pub(crate) mod deepgram;
pub(crate) mod elevenlabs;
pub(crate) mod gemini;
pub(crate) mod openai;
mod tally;
mod transcripts;

use std::sync::{Arc, Mutex as SyncMutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{self, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request};
use axum::http::Method;
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use gateway_core::redact_secrets;
use serde_json::Value;
use tokio::sync::{oneshot, Mutex};
use tokio::time::{interval, sleep, sleep_until, timeout, Instant, MissedTickBehavior};
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};
use url::form_urlencoded;

pub(crate) use self::tally::{AudioTokens, Bill, Tally};
use crate::budget::{Account, VoiceBill, VoiceRefusal, VoiceReport};
use crate::credentials::{check_frame, has_credential};
use crate::error::VoiceError;
use crate::gateway::{Caller, Operation, VoiceGateway};
use crate::json::parse_strict;
use crate::upstream::{Upstream, UpstreamSocket};

/// How often a session looks at its idle time, its breaker and the state of the process.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// How long a side that failed stays open, so that the other direction can still find the reason.
const LINGER: Duration = Duration::from_secs(1);

/// The WebSocket protocol permits this many bytes for the reason of a close frame.
const MAX_REASON_BYTES: usize = 123;

/// The messages of one provider.
pub(crate) trait Protocol: Send {
    /// Checks and measures a message of the client. An unknown message is an error, because the
    /// gateway cannot know what it costs.
    fn client(&mut self, message: &Value, bill: &mut Bill) -> Result<(), VoiceError>;

    /// Checks and measures a binary frame of the client.
    fn client_audio(&mut self, _audio: &[u8], _bill: &mut Bill) -> Result<(), VoiceError> {
        Err(VoiceError::invalid("a message must be a text frame"))
    }

    /// Measures a message of the upstream. An unknown message costs nothing.
    fn upstream(&mut self, message: &Value, bill: &mut Bill);
}

/// A client that asks for a live session.
pub(crate) struct Opening {
    caller: Caller,
    upgrade: WebSocketUpgrade,
    query: Vec<(String, String)>,
}

impl Opening {
    /// Checks the request.
    ///
    /// The query can have only `parameters`. Others can hold a credential, cost extra, or make the
    /// provider send the results to another server.
    pub(crate) async fn new(
        gateway: &VoiceGateway,
        request: Request,
        parameters: &[&str],
    ) -> Result<Self, VoiceError> {
        let caller = gateway.admit_session(&request)?;
        let query = request.uri().query().unwrap_or_default();
        let query: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        for (at, (name, _)) in query.iter().enumerate() {
            if !parameters.contains(&name.as_str()) {
                let message = format!("query parameter \"{name}\" is not supported");
                return Err(VoiceError::InvalidRequest(message));
            }
            if query[..at].iter().any(|(earlier, _)| earlier == name) {
                let message = format!("query parameter \"{name}\" is there twice");
                return Err(VoiceError::InvalidRequest(message));
            }
        }
        let (mut parts, _) = request.into_parts();
        let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
            .await
            .map_err(|rejection| VoiceError::InvalidRequest(rejection.body_text()))?;
        let limits = gateway.limits();
        Ok(Self {
            caller,
            upgrade: upgrade
                .max_frame_size(limits.max_frame_bytes)
                .max_message_size(limits.max_message_bytes),
            query,
        })
    }

    /// Forgets the query, which can have a credential of the client.
    pub(crate) fn without_query(mut self) -> Self {
        self.query.clear();
        self
    }

    pub(crate) fn parameter(&self, name: &str) -> Option<&str> {
        let mut query = self.query.iter();
        query.find_map(|(key, value)| (key == name).then_some(value.as_str()))
    }

    pub(crate) fn required(&self, name: &str) -> Result<String, VoiceError> {
        self.parameter(name)
            .map(str::to_string)
            .ok_or_else(|| VoiceError::invalid(format!("query parameter \"{name}\" is missing")))
    }

    /// Connects to the upstream, and answers the client only when that worked. So a client gets a
    /// normal HTTP error for a session that cannot start.
    ///
    /// A task of its own has the budget from the start. A client can go away at any time, and the
    /// budget must settle all the same.
    pub(crate) async fn start(
        self,
        gateway: &VoiceGateway,
        plan: Plan,
    ) -> Result<Response, VoiceError> {
        let Self {
            caller,
            upgrade,
            query,
        } = self;
        let gateway = gateway.clone();
        let limit = gateway.limits().connect_timeout();
        let (tell, ready) = oneshot::channel();
        let (bring, arrives) = oneshot::channel();
        tokio::spawn(async move {
            match Session::dial(&gateway, caller, plan, &query).await {
                Ok((session, upstream)) => {
                    let _ = tell.send(Ok(()));
                    match timeout(limit, arrives).await {
                        Ok(Ok(client)) => session.run(client, upstream, None).await,
                        _ => session.abandon(upstream).await,
                    }
                }
                Err(error) => {
                    let _ = tell.send(Err(error));
                }
            }
        });
        ready.await.unwrap_or(Err(VoiceError::Internal))?;
        Ok(upgrade.on_upgrade(|client| async move {
            let _ = bring.send(client);
        }))
    }

    /// Answers the client first, for a protocol that names the model in its first message.
    pub(crate) fn start_after_first_message(
        self,
        gateway: &VoiceGateway,
        plan: fn(&Value) -> Result<Plan, VoiceError>,
    ) -> Response {
        let gateway = gateway.clone();
        self.upgrade.on_upgrade(move |mut client| async move {
            let limit = gateway.limits().connect_timeout();
            let dialled = async {
                let first = timeout(limit, first_message(&mut client))
                    .await
                    .map_err(|_| VoiceError::invalid("the first message did not arrive"))??;
                let plan = plan(&parse(&first)?)?;
                let (session, upstream) = Session::dial(&gateway, self.caller, plan, &[]).await?;
                Ok((session, upstream, Frame::Text(first)))
            };
            match dialled.await {
                Ok((session, upstream, first)) => session.run(client, upstream, Some(first)).await,
                Err(error) => {
                    gateway.record_refusal(&error);
                    let (sink, stream) = client.split();
                    let linger = linger(&error);
                    close(
                        sink,
                        stream,
                        client_close(close_reason(&error)),
                        linger,
                        limit,
                    )
                    .await;
                }
            }
        })
    }
}

async fn first_message(client: &mut WebSocket) -> Result<String, VoiceError> {
    loop {
        return match client.recv().await {
            Some(Ok(ws::Message::Text(text))) => Ok(text.to_string()),
            Some(Ok(ws::Message::Ping(_) | ws::Message::Pong(_))) => continue,
            Some(Err(error)) => match client_error(error) {
                End::Error(error) => Err(error),
                _ => Err(VoiceError::invalid("the client went away")),
            },
            _ => Err(VoiceError::invalid(
                "the first message must be a text frame",
            )),
        };
    }
}

/// Reads a message of the client, and refuses credentials in it.
fn parse(text: &str) -> Result<Value, VoiceError> {
    let message = parse_strict(text)
        .map_err(|_| VoiceError::invalid("a message must be JSON without duplicate names"))?;
    check_frame(&message)?;
    if has_credential(&message) {
        return Err(VoiceError::invalid(
            "a message must not have a credential, because the gateway has its own",
        ));
    }
    Ok(message)
}

/// How to open a session with the upstream.
pub(crate) struct Plan {
    pub(crate) operation: Operation,
    pub(crate) model: String,
    pub(crate) path: Vec<String>,
    pub(crate) bill: Bill,
    pub(crate) protocol: Box<dyn Protocol>,
}

/// A message in one direction. Control frames stay on their own side.
#[derive(Debug)]
enum Frame {
    Text(String),
    Binary(Bytes),
}

fn encode_realtime_frame_ndjson(direction: &str, frame: &Frame) -> Option<Vec<u8>> {
    let val = match frame {
        Frame::Text(text) => serde_json::json!({
            "direction": direction,
            "frame_type": "text",
            "text": text,
        }),
        Frame::Binary(data) => serde_json::json!({
            "direction": direction,
            "frame_type": "binary",
            "bytes": data.len(),
            "base64": STANDARD.encode(data),
        }),
    };
    let mut buf = serde_json::to_vec(&val).ok()?;
    buf.push(b'\n');
    Some(buf)
}

impl From<Frame> for Message {
    fn from(frame: Frame) -> Self {
        match frame {
            Frame::Text(text) => Self::text(text),
            Frame::Binary(data) => Self::binary(data),
        }
    }
}

impl From<Frame> for ws::Message {
    fn from(frame: Frame) -> Self {
        match frame {
            Frame::Text(text) => Self::text(text),
            Frame::Binary(data) => Self::binary(data),
        }
    }
}

/// Why a session ends.
#[derive(Debug)]
enum End {
    ClientGone,
    UpstreamClosed(Option<CloseFrame>),
    Idle,
    /// The session reached its longest time.
    Expired,
    Error(VoiceError),
}

/// A session that has an upstream and a budget.
struct Session {
    gateway: VoiceGateway,
    caller: Caller,
    upstream: Arc<Upstream>,
    model: String,
    protocol: Box<dyn Protocol>,
    bill: Bill,
    account: Account,
    transcription: Option<Account>,
}

impl Session {
    async fn dial(
        gateway: &VoiceGateway,
        caller: Caller,
        plan: Plan,
        query: &[(String, String)],
    ) -> Result<(Self, UpstreamSocket), VoiceError> {
        let Plan {
            operation,
            model,
            path,
            bill,
            protocol,
        } = plan;
        let upstream = gateway.route(operation, &model)?;
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        let request = upstream.request(Method::GET, &path, query, &model, &caller.headers)?;
        let account = gateway
            .open_session(&caller, &upstream, &model, operation)
            .await?;
        let socket = match upstream.connect(request).await {
            Ok(socket) => socket,
            Err(error) => {
                account.settle(error.report()).await;
                return Err(error);
            }
        };
        let session = Self {
            gateway: gateway.clone(),
            caller,
            upstream,
            model,
            protocol,
            bill,
            account,
            transcription: None,
        };
        Ok((session, socket))
    }

    /// Ends a session whose client never came.
    async fn abandon(self, upstream: UpstreamSocket) {
        let limit = self.gateway.limits().connect_timeout();
        let (sink, stream) = upstream.split();
        let report = VoiceReport {
            bill: VoiceBill::Nothing,
            status_code: Some(101),
            failed: None,
        };
        tokio::join!(
            self.account.settle(report),
            close(sink, stream, normal_close(), Duration::ZERO, limit),
        );
    }

    /// Checks a frame of the client, and returns the frame for the upstream.
    async fn pass_up(&mut self, frame: Frame, activity: &Activity) -> Result<Frame, VoiceError> {
        // The provider does not bill a frame that stays here. So the bill changes last, also when
        // the session ends while the budget guard still decides.
        let mut bill = self.bill.clone();
        let frame = self.read_client(frame, &mut bill)?;
        if !bill.costs_the_same(&self.bill) {
            activity.touch();
        }
        self.cover(&bill).await?;
        self.bill = bill;
        if let Some(line) = encode_realtime_frame_ndjson("client", &frame) {
            self.account
                .record_raw_request_chunk(Some("application/x-ndjson"), &line);
        }
        Ok(frame)
    }

    fn read_client(&mut self, frame: Frame, bill: &mut Bill) -> Result<Frame, VoiceError> {
        match frame {
            Frame::Text(text) => {
                bill.main.traffic(text.len(), 0);
                let message = parse(&text)?;
                self.protocol.client(&message, bill)?;
                // The order of the names in a tool schema can matter to a model, so the message goes
                // on as it is.
                Ok(Frame::Text(text))
            }
            Frame::Binary(audio) => {
                bill.main.traffic(audio.len(), 0);
                self.protocol.client_audio(&audio, bill)?;
                Ok(Frame::Binary(audio))
            }
        }
    }

    /// Measures a frame of the upstream, and returns the frame for the client.
    async fn pass_down(&mut self, frame: Frame, activity: &Activity) -> Result<Frame, VoiceError> {
        let before = self.bill.clone();
        let text = match &frame {
            Frame::Text(text) => {
                self.bill.main.traffic(0, text.len());
                Some(text.as_str())
            }
            // Gemini sends JSON in binary frames.
            Frame::Binary(data) => {
                self.bill.main.traffic(0, data.len());
                std::str::from_utf8(data).ok()
            }
        };
        let message = text.and_then(|text| serde_json::from_str::<Value>(text).ok());
        if let Some(message) = &message {
            self.protocol.upstream(message, &mut self.bill);
        }
        // The provider did this work, so it counts even when the client does not get it.
        let bill = self.bill.clone();
        if !bill.costs_the_same(&before) {
            activity.touch();
        }
        self.cover(&bill).await?;
        let clean_frame = match frame {
            Frame::Text(text) => {
                let text = self.upstream.hide_error(&text).unwrap_or(text);
                let clean = self.upstream.clean(text.into_bytes());
                Frame::Text(String::from_utf8_lossy(&clean).into_owned())
            }
            Frame::Binary(data) => {
                // Other binary frames are audio.
                let hidden = match message {
                    Some(_) => std::str::from_utf8(&data)
                        .ok()
                        .and_then(|text| self.upstream.hide_error(text)),
                    None => None,
                };
                let data = hidden.map_or(data, Bytes::from);
                Frame::Binary(self.upstream.clean(data.into()).into())
            }
        };
        if let Some(line) = encode_realtime_frame_ndjson("upstream", &clean_frame) {
            self.account
                .record_raw_response_chunk(Some("application/x-ndjson"), &line);
        }
        Ok(clean_frame)
    }

    async fn cover(&mut self, bill: &Bill) -> Result<(), VoiceError> {
        if let (None, Some(model)) = (&self.transcription, &bill.transcription_model) {
            if !self.gateway.serves(&self.upstream, model) {
                return Err(VoiceError::UnknownModel(model.clone()));
            }
            let operation = Operation::Transcription;
            let account = self
                .gateway
                .open_session(&self.caller, &self.upstream, model, operation)
                .await?;
            self.transcription = Some(account);
        }
        self.account.cover(bill.main.total()).await?;
        if let Some(account) = &mut self.transcription {
            account.cover(bill.transcription.total()).await?;
        }
        Ok(())
    }

    /// Finds out if a session without frames must stop.
    async fn check(&mut self, ask_guard: bool) -> Result<(), VoiceError> {
        for account in [Some(&mut self.account), self.transcription.as_mut()] {
            let Some(account) = account else { continue };
            if ask_guard {
                account.recheck().await?;
            } else if let Some(refusal) = account.stopped() {
                return Err(refusal.into());
            }
        }
        Ok(())
    }

    async fn run(self, client: WebSocket, upstream: UpstreamSocket, first: Option<Frame>) {
        let gateway = self.gateway.clone();
        let activity = Activity::start();
        let (mut to_client, mut from_client) = client.split();
        let (mut to_upstream, mut from_upstream) = upstream.split();
        let session = Mutex::new(self);
        let end = tokio::select! {
            end = send_up(&session, &activity, first, &mut from_client, &mut to_upstream) => end,
            end = send_down(&session, &activity, &mut from_upstream, &mut to_client) => end,
            end = watch(&gateway, &session, &activity) => end,
        };

        let Self {
            caller,
            upstream,
            model,
            bill,
            account,
            transcription,
            ..
        } = session.into_inner();
        let (code, reason) = match &end {
            End::ClientGone => (1000, String::new()),
            End::UpstreamClosed(frame) => upstream_reason(&upstream, frame.as_ref()),
            End::Idle => (1001, "idle_timeout".to_string()),
            End::Expired => (1001, "session_limit".to_string()),
            End::Error(error) => {
                gateway.record_refusal(error);
                close_reason(error)
            }
        };
        let usage = bill.main.total();
        tracing::info!(
            app = %caller.attribution.app_name,
            upstream = upstream.name(),
            model,
            code,
            reason,
            ?usage,
            "a live voice session ended"
        );
        let report = |usage| VoiceReport {
            bill: VoiceBill::Usage(usage),
            status_code: Some(101),
            failed: match &end {
                End::Error(
                    VoiceError::InvalidRequest(_) | VoiceError::Guard(_) | VoiceError::TooLarge,
                ) => Some(true),
                End::Error(_) => None,
                _ => Some(false),
            },
        };
        let settle = async {
            let transcription = async {
                if let Some(account) = transcription {
                    account.settle(report(bill.transcription.total())).await;
                }
            };
            tokio::join!(account.settle(report(usage)), transcription);
        };
        let limit = gateway.limits().connect_timeout();
        let linger = match &end {
            End::Error(error) => linger(error),
            _ => Duration::ZERO,
        };
        let goodbye = client_close((code, reason));
        tokio::join!(
            settle,
            close(
                to_upstream,
                from_upstream,
                normal_close(),
                Duration::ZERO,
                limit
            ),
            close(to_client, from_client, goodbye, linger, limit),
        );
    }
}

/// Forwards the frames of the client.
async fn send_up(
    session: &Mutex<Session>,
    activity: &Activity,
    mut first: Option<Frame>,
    client: &mut SplitStream<WebSocket>,
    upstream: &mut SplitSink<UpstreamSocket, Message>,
) -> End {
    let mut pace = Pace::new(
        session
            .lock()
            .await
            .gateway
            .limits()
            .max_messages_per_second,
    );
    loop {
        pace.wait().await;
        let frame = match first.take() {
            Some(frame) => frame,
            None => match client.next().await {
                Some(Ok(ws::Message::Text(text))) => Frame::Text(text.to_string()),
                Some(Ok(ws::Message::Binary(data))) => Frame::Binary(data),
                Some(Ok(ws::Message::Ping(_) | ws::Message::Pong(_))) => continue,
                Some(Ok(ws::Message::Close(_))) | None => return End::ClientGone,
                Some(Err(error)) => return client_error(error),
            },
        };
        let frame = match session.lock().await.pass_up(frame, activity).await {
            Ok(frame) => frame,
            Err(error) => return End::Error(error),
        };
        if upstream.send(frame.into()).await.is_err() {
            // The upstream can have sent a close frame with the reason.
            sleep(LINGER).await;
            return lost_upstream();
        }
    }
}

/// Forwards the frames of the upstream.
async fn send_down(
    session: &Mutex<Session>,
    activity: &Activity,
    upstream: &mut SplitStream<UpstreamSocket>,
    client: &mut SplitSink<WebSocket, ws::Message>,
) -> End {
    loop {
        let frame = match upstream.next().await {
            Some(Ok(Message::Text(text))) => Frame::Text(text.to_string()),
            Some(Ok(Message::Binary(data))) => Frame::Binary(data),
            Some(Ok(Message::Close(frame))) => return End::UpstreamClosed(frame),
            Some(Ok(_)) => continue,
            None => return End::UpstreamClosed(None),
            Some(Err(SocketError::Capacity(_))) => {
                let message = "a message of the upstream is too large";
                return End::Error(VoiceError::upstream(message));
            }
            Some(Err(_)) => return lost_upstream(),
        };
        let frame = match session.lock().await.pass_down(frame, activity).await {
            Ok(frame) => frame,
            Err(error) => return End::Error(error),
        };
        if client.send(frame.into()).await.is_err() {
            return End::ClientGone;
        }
    }
}

/// Slows a client down that sends too many messages.
///
/// The gateway stops to read, and then the network makes the client wait. So a client that sends all
/// its messages at once after a short break does not lose its session.
struct Pace {
    limit: u64,
    second: Instant,
    count: u64,
}

impl Pace {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            second: Instant::now(),
            count: 0,
        }
    }

    async fn wait(&mut self) {
        const SECOND: Duration = Duration::from_secs(1);
        if self.count >= self.limit {
            sleep_until(self.second + SECOND).await;
        }
        if self.second.elapsed() >= SECOND {
            self.second = Instant::now();
            self.count = 0;
        }
        self.count += 1;
    }
}

/// Stops a session that is idle or too long, that lost its budget, or whose process stops.
async fn watch(gateway: &VoiceGateway, session: &Mutex<Session>, activity: &Activity) -> End {
    let limits = *gateway.limits();
    let mut ticks = interval(WATCH_INTERVAL);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let started = Instant::now();
    let mut asked = started;
    loop {
        ticks.tick().await;
        if gateway.must_close_sessions() {
            return End::Error(VoiceError::Draining {
                retry_after_secs: 0,
            });
        }
        if activity.idle() >= limits.idle_timeout() {
            return End::Idle;
        }
        if started.elapsed() >= limits.max_session() {
            return End::Expired;
        }
        let ask_guard = asked.elapsed() >= limits.budget_step();
        if ask_guard {
            asked = Instant::now();
        }
        if let Err(error) = session.lock().await.check(ask_guard).await {
            return End::Error(error);
        }
    }
}

/// The time of the last message in either direction that costs something.
struct Activity(SyncMutex<Instant>);

impl Activity {
    fn start() -> Self {
        Self(SyncMutex::new(Instant::now()))
    }

    fn touch(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    fn idle(&self) -> Duration {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .elapsed()
    }
}

fn client_error(error: axum::Error) -> End {
    match error
        .into_inner()
        .downcast::<SocketError>()
        .map(|error| *error)
    {
        Ok(SocketError::Capacity(_)) => End::Error(VoiceError::TooLarge),
        Ok(SocketError::Protocol(ProtocolError::ResetWithoutClosingHandshake)) => End::ClientGone,
        Ok(SocketError::Protocol(_) | SocketError::Utf8(_)) => {
            End::Error(VoiceError::invalid("a WebSocket frame is not valid"))
        }
        _ => End::ClientGone,
    }
}

fn lost_upstream() -> End {
    End::Error(VoiceError::upstream("the upstream connection was lost"))
}

/// A client that sends too much cannot be read any more, so the gateway cannot see it close.
fn linger(error: &VoiceError) -> Duration {
    match error {
        VoiceError::TooLarge => LINGER,
        _ => Duration::ZERO,
    }
}

/// The close code and the reason for an error of the gateway.
fn close_reason(error: &VoiceError) -> (u16, String) {
    let (_, name) = error.classify();
    let code = match error {
        VoiceError::TooLarge => 1009,
        VoiceError::Draining { .. } => 1012,
        VoiceError::Busy | VoiceError::Refused(VoiceRefusal::Unavailable) => 1013,
        VoiceError::UpstreamStatus { .. }
        | VoiceError::UpstreamTimeout
        | VoiceError::Upstream { .. }
        | VoiceError::Internal => 1011,
        _ => 1008,
    };
    let reason = match error {
        VoiceError::InvalidRequest(message) => {
            shorten(redact_secrets(&format!("{name}: {message}"), &[]))
        }
        _ => name.to_string(),
    };
    (code, reason)
}

/// The close code and the reason of the upstream, without credentials.
fn upstream_reason(upstream: &Upstream, frame: Option<&CloseFrame>) -> (u16, String) {
    match frame {
        Some(frame) if frame.code.is_allowed() => {
            let code = frame.code.into();
            (code, shorten(upstream.close_reason(code, &frame.reason)))
        }
        _ => (1000, String::new()),
    }
}

fn shorten(mut reason: String) -> String {
    let mut end = reason.len().min(MAX_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.truncate(end);
    reason
}

/// A close frame for the upstream. The provider must not learn why the gateway stops.
fn normal_close() -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "".into(),
    }))
}

fn client_close((code, reason): (u16, String)) -> ws::Message {
    ws::Message::Close(Some(ws::CloseFrame {
        code,
        reason: reason.into(),
    }))
}

/// Sends a close frame, and reads until the other side closes too.
///
/// A socket that closes with unread data resets the connection, and then the other side can lose
/// the close frame.
async fn close<M, T, E>(
    mut sink: impl Sink<M> + Unpin,
    mut stream: impl Stream<Item = Result<T, E>> + Unpin,
    message: M,
    linger: Duration,
    limit: Duration,
) {
    let handshake = async {
        // A side that closed first refuses the frame, and the reads below answer it.
        let _ = sink.send(message).await;
        while let Some(Ok(_)) = stream.next().await {}
        sleep(linger).await;
    };
    let _ = timeout(limit, handshake).await;
}

/// Size of the data in a base64 text.
fn base64_size(encoded: &str) -> u64 {
    encoded.trim_end_matches('=').len() as u64 * 3 / 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_size_ignores_padding() {
        for (encoded, size) in [("", 0), ("QQ==", 1), ("QUI=", 2), ("QUJD", 3)] {
            assert_eq!(base64_size(encoded), size, "{encoded}");
        }
    }

    #[test]
    fn long_reasons_end_at_a_character() {
        assert_eq!(shorten("short".to_string()), "short");
        let reason = shorten("é".repeat(100));
        assert_eq!(reason.len(), 122);
    }

    #[test]
    fn a_reason_has_no_credential() {
        let error = VoiceError::invalid("bad event \"sk-proj-abcdefgh12345678\"");
        let (code, reason) = close_reason(&error);
        assert_eq!(code, 1008);
        assert!(reason.starts_with("invalid_request: bad event"));
        assert!(!reason.contains("abcdefgh"), "{reason}");
    }

    #[test]
    fn a_refusal_shows_its_code_only() {
        let refusal = VoiceRefusal::Refused {
            code: "daily_cap_reached",
            message: "the app used 5000000 of 5000000".to_string(),
            retry_after_secs: Some(60),
        };
        let expected = (1008, "daily_cap_reached".to_string());
        assert_eq!(close_reason(&refusal.into()), expected);
        let unavailable = VoiceError::from(VoiceRefusal::Unavailable);
        assert_eq!(close_reason(&unavailable).0, 1013);
    }
}
