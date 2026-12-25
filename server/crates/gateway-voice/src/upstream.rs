//! The single exit to direct HTTP and WebSocket upstreams.
//!
//! Every request passes the Track A guard with its final URL and headers. The HTTP client connects
//! only to addresses from a resolver that refuses the private network, so a DNS answer cannot lead
//! a request there. WebSockets use the same client and the same checks.

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_TYPE, RETRY_AFTER, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use gateway_core::{
    assert_direct_http_allowed, ConfigError, CredentialKind, GatewayConfig, GuardError,
    OAuthGuardInput, ProviderKind, UpstreamConfig,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder, Response, Upgraded};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;
use url::{Host, Url};

use crate::config::{invalid, VoiceConfig};
use crate::error::VoiceError;
use crate::scrub::{header_secrets, Secrets, MIN_HEADER_SECRET_LEN};

/// Caller headers that the gateway forwards. All other caller headers stop here.
const FORWARDED_HEADERS: [&str; 4] = [
    "traceparent",
    "tracestate",
    "x-correlation-id",
    "x-request-id",
];

/// Hosts of consumer accounts and their sign-in pages. Only an official SDK or CLI may use them.
const CONSUMER_OAUTH_HOSTS: [&str; 13] = [
    "accounts.google.com",
    "accounts.x.ai",
    "auth.openai.com",
    "auth.x.ai",
    "chat.openai.com",
    "chatgpt.com",
    "claude.ai",
    "cloudcode-pa.googleapis.com",
    "console.anthropic.com",
    "gemini.google.com",
    "grok.com",
    "oauth2.googleapis.com",
    "platform.claude.com",
];

/// Cloud metadata services with addresses that look public or private.
const METADATA_ADDRESSES: [IpAddr; 5] = [
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)),
];

/// How much of an error text goes to the log.
const MAX_LOGGED_CHARS: usize = 1_000;

#[derive(Debug)]
struct BlockedAddress;

impl fmt::Display for BlockedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the address is blocked")
    }
}

impl StdError for BlockedAddress {}

/// The networks that an upstream can be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Public,
    /// A self-hosted upstream without TLS. Its key must not cross the internet in clear text.
    Private,
    /// A self-hosted upstream with TLS.
    Any,
}

impl Reach {
    fn allows(self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        !METADATA_ADDRESSES.contains(&ip)
            && match self {
                Self::Public => is_public(ip),
                Self::Private => is_private(ip),
                Self::Any => is_public(ip) || is_private(ip),
            }
    }
}

/// The IPv4 address that a mapped (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) address reaches.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, high, low] | [0x0064, 0xff9b, 0, 0, 0, 0, high, low] => {
            let [a, b] = high.to_be_bytes();
            let [c, d] = low.to_be_bytes();
            Some(Ipv4Addr::new(a, b, c, d))
        }
        _ => None,
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || is_shared(v4),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

/// Carrier-grade NAT, which overlay networks also use (`100.64.0.0/10`).
fn is_shared(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

/// Addresses with global reach. Reserved, link-local, multicast and tunnel ranges are not public.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(is_private(ip)
                || v4.is_link_local()
                || v4.is_documentation()
                || matches!((a, b, c), (0, ..) | (192, 0, 0) | (192, 88, 99))
                || (a == 198 && matches!(b, 18 | 19))
                || a >= 224)
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            let global_unicast = a & 0xe000 == 0x2000;
            let special = (a == 0x2001 && (b < 0x0200 || b == 0x0db8))
                || a == 0x2002
                || (a == 0x3fff && b < 0x1000);
            global_unicast && !special
        }
    }
}

/// Refuses consumer OAuth hosts and blocked literal addresses.
///
/// The HTTP client does not call the resolver for a literal address, so this check is separate.
fn check_host(provider: ProviderKind, url: &Url, reach: Reach) -> Result<(), VoiceError> {
    let ip = match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            let is_consumer = CONSUMER_OAUTH_HOSTS.iter().any(|host| {
                name.strip_suffix(host)
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            });
            if is_consumer {
                return Err(GuardError::OAuthOnDirectHttp {
                    provider: provider.as_str().to_string(),
                    message: format!("\"{name}\" is a consumer OAuth host"),
                }
                .into());
            }
            return Ok(());
        }
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        None => return Err(VoiceError::invalid("the upstream URL has no host")),
    };
    if reach.allows(ip) {
        Ok(())
    } else {
        Err(VoiceError::Blocked)
    }
}

/// Resolves names, and refuses a name if any of its addresses is blocked.
struct GuardedResolver {
    reach: Reach,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let reach = self.reach;
        Box::pin(async move {
            let host = name.as_str().to_string();
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if let Some(address) = addresses.iter().find(|address| !reach.allows(address.ip())) {
                tracing::warn!(%host, ip = %address.ip(), "a voice upstream has a blocked address");
                return Err(BlockedAddress.into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn lossy(value: &HeaderValue) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

pub(crate) type UpstreamSocket = WebSocketStream<Upgraded>;

/// A direct upstream with a paid API key, or a self-hosted upstream.
pub(crate) struct Upstream {
    name: String,
    provider: ProviderKind,
    credential_kind: CredentialKind,
    auth_mode: Option<String>,
    api_key: Option<String>,
    base_url: Url,
    /// Headers from the configuration, with the credential.
    headers: HeaderMap,
    secrets: Secrets,
    self_hosted: bool,
    reach: Reach,
    client: Client,
    connect_timeout: Duration,
    max_response_bytes: usize,
    socket_config: WebSocketConfig,
}

impl Upstream {
    /// The values of all configured headers are secret, unless their names are in
    /// `public_headers`.
    pub(crate) fn new(config: &UpstreamConfig, voice: &VoiceConfig) -> Result<Self, ConfigError> {
        GatewayConfig {
            allow_local_upstreams_for_tests: voice.allow_local_upstreams_for_tests,
            upstreams: vec![config.clone()],
            ..GatewayConfig::default()
        }
        .validate_upstreams()?;
        let limits = &voice.limits;
        let field = |name: &str| format!("upstreams.{}.{name}", config.name);

        let base_url = config
            .base_url
            .as_deref()
            .or(default_base_url(config.provider))
            .ok_or_else(|| invalid(field("base_url"), "is necessary for this provider"))?;
        let base_url =
            Url::parse(base_url).map_err(|_| invalid(field("base_url"), "is not a valid URL"))?;
        let self_hosted = config.credential_kind == CredentialKind::Local
            || matches!(
                config.provider,
                ProviderKind::LocalLlm | ProviderKind::Basalt
            );
        let reach = match (base_url.scheme(), self_hosted) {
            ("https", false) => Reach::Public,
            ("https", true) => Reach::Any,
            (_, true) => Reach::Private,
            (_, false) => return Err(invalid(field("base_url"), "must use https")),
        };
        check_host(config.provider, &base_url, reach)
            .map_err(|error| invalid(field("base_url"), error.to_string()))?;

        let mut secrets: Vec<String> = config.api_key.iter().cloned().collect();
        let mut headers = HeaderMap::new();
        for (name, text) in &config.headers {
            let parsed = HeaderName::try_from(name).ok().zip(sensitive(text));
            let (name, value) =
                parsed.ok_or_else(|| invalid(field("headers"), "has an invalid header"))?;
            let is_public = voice
                .public_headers
                .iter()
                .any(|public| public.eq_ignore_ascii_case(name.as_str()));
            if !is_public {
                // The gateway would find a short value in normal content all the time.
                if text.len() < MIN_HEADER_SECRET_LEN {
                    let message = format!(
                        "header \"{name}\" is too short for a secret. \
                         If it is not one, add it to voice.public_headers"
                    );
                    return Err(invalid(field("headers"), message));
                }
                secrets.extend(header_secrets(text));
            }
            headers.insert(name, value);
        }
        match (config.credential_kind, &config.api_key) {
            (CredentialKind::AiCloudSso | CredentialKind::OAuth, _) => {
                return Err(invalid(
                    field("credential_kind"),
                    "is not possible for direct voice upstreams",
                ));
            }
            (CredentialKind::ApiKey, None) => {
                return Err(invalid(field("api_key"), "is necessary"));
            }
            (_, Some(key)) => {
                let (name, value) = credential_header(config.provider, key);
                let value = sensitive(&value)
                    .ok_or_else(|| invalid(field("api_key"), "is not a valid header value"))?;
                headers.insert(name, value);
            }
            (_, None) => {}
        }

        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .referer(false)
            // WebSocket upgrades need HTTP/1.1.
            .http1_only()
            .connect_timeout(limits.connect_timeout())
            .read_timeout(limits.response_timeout())
            .dns_resolver(Arc::new(GuardedResolver { reach }))
            .build()
            .map_err(|_| invalid(field("base_url"), "cannot start an HTTP client"))?;

        Ok(Self {
            name: config.name.clone(),
            provider: config.provider,
            credential_kind: config.credential_kind,
            auth_mode: config.auth_mode.clone(),
            api_key: config.api_key.clone(),
            base_url,
            headers,
            secrets: Secrets::new(secrets),
            self_hosted,
            reach,
            client,
            connect_timeout: limits.connect_timeout(),
            max_response_bytes: limits.max_response_bytes,
            socket_config: WebSocketConfig::default()
                .max_frame_size(Some(limits.max_frame_bytes))
                .max_message_size(Some(limits.max_message_bytes)),
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn provider(&self) -> ProviderKind {
        self.provider
    }

    pub(crate) fn is_self_hosted(&self) -> bool {
        self.self_hosted
    }

    /// Logs a raw error payload from a self-hosted upstream and returns a generic error JSON.
    pub(crate) fn hide_raw_error(&self, text: &str) -> String {
        self.log_error(text);
        generic_error().to_string()
    }

    /// Builds a request and checks its final URL and headers against the Track A guard.
    pub(crate) fn request(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        model: &str,
        caller: &HeaderMap,
    ) -> Result<RequestBuilder, VoiceError> {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .map_err(|()| VoiceError::invalid("the upstream URL cannot have a path"))?
            .pop_if_empty()
            .extend(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }

        let mut headers = HeaderMap::new();
        for name in FORWARDED_HEADERS {
            if let Some(value) = caller.get(name) {
                headers.insert(name, value.clone());
            }
        }
        headers.extend(self.headers.clone());

        check_host(self.provider, &url, self.reach)?;
        assert_direct_http_allowed(&OAuthGuardInput {
            provider: self.provider.as_str().to_string(),
            model: Some(model.to_string()),
            auth_mode: self.auth_mode.clone(),
            credential_type: Some(self.credential_kind.as_str().to_string()),
            api_key: self.api_key.clone(),
            base_url: Some(url.to_string()),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), lossy(value)))
                .collect(),
            ..OAuthGuardInput::default()
        })?;
        Ok(self.client.request(method, url).headers(headers))
    }

    pub(crate) async fn send(&self, request: RequestBuilder) -> Result<Response, VoiceError> {
        let response = request
            .send()
            .await
            .map_err(|error| self.transport(&error))?;
        if response.status().is_success() {
            Ok(response)
        } else {
            Err(self.status_error(response).await)
        }
    }

    pub(crate) async fn read_all(&self, mut response: Response) -> Result<Vec<u8>, VoiceError> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| self.transport(&error))?
        {
            if body.len() + chunk.len() > self.max_response_bytes {
                return Err(VoiceError::upstream(
                    "the upstream answer is larger than the configured limit",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(self.clean(body))
    }

    /// Upgrades a request to a WebSocket.
    pub(crate) async fn connect(
        &self,
        request: RequestBuilder,
    ) -> Result<UpstreamSocket, VoiceError> {
        tokio::time::timeout(self.connect_timeout, self.handshake(request))
            .await
            .map_err(|_| VoiceError::UpstreamTimeout)?
    }

    async fn handshake(&self, request: RequestBuilder) -> Result<UpstreamSocket, VoiceError> {
        let key = generate_key();
        let response = request
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header(SEC_WEBSOCKET_VERSION, "13")
            .header(SEC_WEBSOCKET_KEY, &key)
            .send()
            .await
            .map_err(|error| self.transport(&error))?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(self.status_error(response).await);
        }
        let accepted = response
            .headers()
            .get(SEC_WEBSOCKET_ACCEPT)
            .is_some_and(|accept| {
                accept.as_bytes() == derive_accept_key(key.as_bytes()).as_bytes()
            });
        if !accepted {
            return Err(VoiceError::upstream(
                "the upstream sent an invalid WebSocket handshake",
            ));
        }
        let socket = response
            .upgrade()
            .await
            .map_err(|error| self.transport(&error))?;
        Ok(WebSocketStream::from_raw_socket(socket, Role::Client, Some(self.socket_config)).await)
    }

    async fn status_error(&self, response: Response) -> VoiceError {
        let status = response.status();
        let retry_after = response.headers().get(RETRY_AFTER).cloned();
        let message = self
            .read_all(response)
            .await
            .ok()
            .and_then(|body| error_message(&body))
            .unwrap_or_else(|| "no details".to_string());
        VoiceError::UpstreamStatus {
            status,
            message: self.explain(status, &message),
            retry_after,
        }
    }

    /// The error text of the provider for the client. Only the log has that of a self-hosted
    /// upstream, because it can name hosts of the private network.
    fn explain(&self, status: StatusCode, message: &str) -> String {
        let message = self.secrets.redact(message);
        if !self.self_hosted {
            return message;
        }
        let shown: String = message.chars().take(MAX_LOGGED_CHARS).collect();
        tracing::warn!(upstream = %self.name, %status, message = ?shown, "a voice upstream refused");
        "the log of the gateway has the details".to_string()
    }

    /// The reason in a close frame of the upstream, for the client.
    pub(crate) fn close_reason(&self, code: u16, reason: &str) -> String {
        let reason = self.secrets.redact(reason);
        if !self.self_hosted || reason.is_empty() {
            return reason;
        }
        tracing::info!(upstream = %self.name, code, ?reason, "a voice upstream closed a session");
        String::new()
    }

    /// Replaces the errors in a message of a session. Only the log has those of a self-hosted
    /// upstream. Returns `None` when the message can go to the client as it is.
    pub(crate) fn hide_error(&self, text: &str) -> Option<String> {
        if !self.self_hosted {
            return None;
        }
        let shown = match serde_json::from_str::<Value>(text) {
            Ok(mut message) => {
                let errors = hide_errors(&mut message);
                if errors.is_empty() {
                    return None;
                }
                for error in errors {
                    self.log_error(&error.to_string());
                }
                message.to_string()
            }
            // Only an error text or a page is not JSON.
            Err(_) => {
                self.log_error(text);
                generic_error().to_string()
            }
        };
        Some(shown)
    }

    /// The same for complete lines of server-sent events. `is_error` keeps between the calls whether
    /// the name of the current event is one of an error.
    pub(crate) fn hide_errors_in_events(&self, lines: Bytes, is_error: &mut bool) -> Bytes {
        if !self.self_hosted {
            return lines;
        }
        let mut shown = Vec::with_capacity(lines.len());
        for line in lines.split_inclusive(|&byte| byte == b'\n') {
            let content = line.trim_ascii_end();
            let end = &line[content.len()..];
            let is_field = |name: &&[u8]| content.starts_with(name);
            // A client can take this for the end of a line.
            let is_split = content.contains(&b'\r');
            if let Some(name) = content.strip_prefix(b"event:") {
                *is_error = is_error_name(&String::from_utf8_lossy(name.trim_ascii()));
            } else if content.is_empty() {
                *is_error = false;
            }
            if let Some(data) = content.strip_prefix(b"data:") {
                let data = String::from_utf8_lossy(data.trim_ascii());
                let hidden = match &*data {
                    "" => None,
                    data if *is_error => {
                        self.log_error(data);
                        Some(generic_error().to_string())
                    }
                    "[DONE]" => None,
                    data => self.hide_error(data),
                };
                match hidden {
                    Some(error) => shown.extend_from_slice(format!("data: {error}").as_bytes()),
                    None => shown.extend_from_slice(content),
                }
            } else if content.is_empty()
                || !is_split && [&b"event:"[..], b"id:", b"retry:"].iter().any(is_field)
            {
                shown.extend_from_slice(content);
            } else {
                // A client ignores this line, but it can have a text of the server.
                self.log_error(&String::from_utf8_lossy(content));
                shown.push(b':');
            }
            shown.extend_from_slice(end);
        }
        shown.into()
    }

    fn log_error(&self, text: &str) {
        let text = self.secrets.redact(text);
        let shown: String = text.chars().take(MAX_LOGGED_CHARS).collect();
        tracing::warn!(upstream = %self.name, message = ?shown, "a voice upstream sent an error");
    }

    /// Removes the credentials of the gateway from content of the provider, and nothing else.
    pub(crate) fn clean(&self, content: Vec<u8>) -> Vec<u8> {
        self.secrets.clean(content)
    }

    /// The same for a part of a stream. See [`Secrets::clean_part`].
    pub(crate) fn clean_part(&self, held: &mut Vec<u8>, is_last: bool) -> Vec<u8> {
        self.secrets.clean_part(held, is_last)
    }

    pub(crate) fn transport(&self, error: &reqwest::Error) -> VoiceError {
        let mut source: Option<&(dyn StdError + 'static)> = Some(error);
        while let Some(current) = source {
            if current.is::<BlockedAddress>() {
                return VoiceError::Blocked;
            }
            source = current.source();
        }
        tracing::warn!(
            upstream = %self.name,
            error = %self.secrets.redact(&format!("{error:?}")),
            "a voice upstream failed"
        );
        if error.is_timeout() && !error.is_connect() {
            return VoiceError::UpstreamTimeout;
        }
        VoiceError::Upstream {
            message: "the connection to the upstream failed",
            unsent: error.is_connect(),
        }
    }
}

pub(crate) fn content_type(response: &Response) -> HeaderValue {
    response
        .headers()
        .get(CONTENT_TYPE)
        .cloned()
        .unwrap_or(HeaderValue::from_static("application/octet-stream"))
}

fn default_base_url(provider: ProviderKind) -> Option<&'static str> {
    match provider {
        ProviderKind::OpenAi => Some("https://api.openai.com"),
        ProviderKind::Gemini => Some("https://generativelanguage.googleapis.com"),
        ProviderKind::Deepgram => Some("https://api.deepgram.com"),
        ProviderKind::ElevenLabs => Some("https://api.elevenlabs.io"),
        _ => None,
    }
}

fn credential_header(provider: ProviderKind, key: &str) -> (HeaderName, String) {
    match provider {
        ProviderKind::Gemini => (HeaderName::from_static("x-goog-api-key"), key.to_string()),
        ProviderKind::ElevenLabs => (HeaderName::from_static("xi-api-key"), key.to_string()),
        ProviderKind::Deepgram => (AUTHORIZATION, format!("Token {key}")),
        _ => (AUTHORIZATION, format!("Bearer {key}")),
    }
}

/// A header value that debug output hides.
fn sensitive(value: &str) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(value).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// The event for the client when a self-hosted upstream sends an error.
fn generic_error() -> Value {
    json!({
        "type": "error",
        "error": {
            "type": "server_error",
            "code": "upstream_error",
            "message": "the log of the gateway has the details",
        },
    })
}

/// Whether an event with this name is an error, such as `error` or `speech.audio.error`.
fn is_error_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with("error")
}

/// Replaces an error event, and the errors at any depth of another one. Returns what was there. The
/// rest of an event can have a conversation, which must not be in a log.
fn hide_errors(message: &mut Value) -> Vec<Value> {
    let is_error = match message.get("type").and_then(Value::as_str) {
        Some(kind) => is_error_name(kind),
        None => find_error_message(message).is_some(),
    };
    if is_error {
        return vec![std::mem::replace(message, generic_error())];
    }
    let mut errors = Vec::new();
    hide_nested_errors(message, &mut errors);
    errors
}

fn hide_nested_errors(value: &mut Value, errors: &mut Vec<Value>) {
    match value {
        Value::Array(items) => {
            for item in items {
                hide_nested_errors(item, errors);
            }
        }
        Value::Object(fields) => {
            for (name, value) in fields {
                match name.as_str() {
                    "error" if value.is_null() => {}
                    "error" => {
                        let generic = generic_error()["error"].take();
                        errors.push(std::mem::replace(value, generic));
                    }
                    // A function of the client can have a parameter with this name.
                    "tools" => {}
                    _ => hide_nested_errors(value, errors),
                }
            }
        }
        _ => {}
    }
}

/// Finds the message in the error formats of the supported providers.
fn error_message(body: &[u8]) -> Option<String> {
    find_error_message(&serde_json::from_slice(body).ok()?)
}

fn find_error_message(body: &Value) -> Option<String> {
    [
        "/error/message",
        "/detail/message",
        "/err_msg",
        "/message",
        "/error",
        "/detail",
    ]
    .iter()
    .find_map(|path| body.pointer(path)?.as_str())
    .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY_REACH: [Reach; 3] = [Reach::Public, Reach::Private, Reach::Any];

    /// The kinds of upstream that can use the address.
    fn reached_by(ip: &str) -> Vec<Reach> {
        let ip = ip.parse().unwrap();
        let mut reached = EVERY_REACH.to_vec();
        reached.retain(|reach| reach.allows(ip));
        reached
    }

    #[test]
    fn public_addresses_need_tls() {
        for ip in [
            "8.8.8.8",
            "104.18.7.192",
            "2606:4700::6812:7c0",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert_eq!(reached_by(ip), [Reach::Public, Reach::Any], "{ip}");
        }
    }

    #[test]
    fn private_addresses_need_a_self_hosted_upstream() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "fd12:3456::1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert_eq!(reached_by(ip), [Reach::Private, Reach::Any], "{ip}");
        }
    }

    #[test]
    fn metadata_and_special_addresses_are_never_allowed() {
        for ip in [
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "192.0.0.192",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "fe80::1",
            "ff02::1",
            "::",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            // 6to4, Teredo, IPv4-compatible and local NAT64 forms of a private address.
            "2002:a9fe:a9fe::1",
            "2001:0:a9fe:a9fe::1",
            "::7f00:1",
            "64:ff9b:1::7f00:1",
            "2001:db8::1",
        ] {
            assert_eq!(reached_by(ip), [], "{ip}");
        }
    }

    fn host(url: &str, reach: Reach) -> Result<(), VoiceError> {
        check_host(ProviderKind::OpenAi, &Url::parse(url).unwrap(), reach)
    }

    #[test]
    fn consumer_oauth_hosts_are_refused() {
        for url in [
            "https://chatgpt.com/backend-api",
            "https://CHATGPT.com./x",
            "https://eu.chatgpt.com/",
            "https://claude.ai/",
            "https://cloudcode-pa.googleapis.com/",
        ] {
            let error = host(url, Reach::Any).unwrap_err();
            assert!(
                matches!(
                    error,
                    VoiceError::Guard(GuardError::OAuthOnDirectHttp { .. })
                ),
                "{url}"
            );
        }
        assert!(host("https://api.openai.com/", Reach::Public).is_ok());
        assert!(host("https://notchatgpt.com/", Reach::Public).is_ok());
    }

    #[test]
    fn encoded_literal_addresses_are_refused() {
        for url in [
            "http://2130706433/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let result = host(url, Reach::Public);
            assert!(matches!(result, Err(VoiceError::Blocked)), "{url}");
        }
    }

    #[test]
    fn provider_error_formats_give_one_message() {
        for (body, message) in [
            (r#"{"error":{"message":"a"}}"#, "a"),
            (r#"{"detail":{"status":"x","message":"b"}}"#, "b"),
            (r#"{"err_code":"X","err_msg":"c"}"#, "c"),
            (r#"{"error":"d"}"#, "d"),
        ] {
            assert_eq!(error_message(body.as_bytes()).as_deref(), Some(message));
        }
        assert_eq!(error_message(b"<html>"), None);
    }

    /// Header `x-region` is public.
    fn upstream(edit: impl FnOnce(&mut UpstreamConfig)) -> Result<Upstream, ConfigError> {
        let mut config = UpstreamConfig {
            name: "test".to_string(),
            provider: ProviderKind::OpenAi,
            track: gateway_core::Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: None,
            api_key: Some("sk-proj-0123456789".to_string()),
            base_url: None,
            headers: Default::default(),
            enabled: true,
        };
        edit(&mut config);
        let limits = crate::config::VoiceLimits {
            max_request_bytes: 1,
            max_upload_bytes: 1,
            max_response_bytes: 1,
            max_frame_bytes: 1,
            max_message_bytes: 1,
            max_concurrent: 1,
            max_concurrent_per_app: 1,
            connect_timeout_secs: 1,
            response_timeout_secs: 1,
            idle_timeout_secs: 1,
            request_timeout_secs: 1,
            max_session_secs: 1,
            max_messages_per_second: 1,
            budget_step_secs: 1,
        };
        let voice = VoiceConfig {
            limits,
            routes: Vec::new(),
            public_headers: vec!["X-Region".to_string()],
            allow_local_upstreams_for_tests: false,
        };
        Upstream::new(&config, &voice)
    }

    #[test]
    fn unsafe_upstreams_are_configuration_errors() {
        assert!(upstream(|_| {}).is_ok());
        for base_url in [
            "http://127.0.0.1:9000",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://chatgpt.com/backend-api",
        ] {
            let result = upstream(|config| config.base_url = Some(base_url.to_string()));
            assert!(result.is_err(), "{base_url}");
        }
        assert!(upstream(|config| config.api_key = None).is_err());
        assert!(upstream(|config| config.api_key = Some("aisg_0123456789".to_string())).is_err());
        assert!(upstream(|config| config.credential_kind = CredentialKind::OAuth).is_err());
        // A public host without TLS would show the key to the network.
        let result = upstream(|config| {
            config.provider = ProviderKind::LocalLlm;
            config.base_url = Some("http://8.8.8.8".to_string());
        });
        assert!(result.is_err());
    }

    #[test]
    fn every_header_is_secret_unless_it_is_public() {
        let with = |headers: &[(&str, &str)]| {
            upstream(|config| {
                let header = |(name, value): &(&str, &str)| (name.to_string(), value.to_string());
                config.headers = headers.iter().map(header).collect();
            })
        };
        let upstream = with(&[
            ("cf-access-client-secret", "cfsecret0123"),
            ("proxy-authorization", "Bearer plainsecret0123"),
            ("x-unusual", "hunter2222"),
            ("x-region", "eu"),
        ])
        .unwrap();
        let sent = "sk-proj-0123456789 cfsecret0123 plainsecret0123 hunter2222 eu sk-proj-other";
        let clean = upstream.clean(sent.into());
        assert_eq!(
            String::from_utf8(clean).unwrap(),
            "[REDACTED] [REDACTED] [REDACTED] [REDACTED] eu sk-proj-other"
        );
        assert!(with(&[("x-unusual", "eu")]).is_err());
    }

    fn private() -> Upstream {
        upstream(|config| {
            config.provider = ProviderKind::LocalLlm;
            config.base_url = Some("http://10.0.0.7".to_string());
        })
        .unwrap()
    }

    const DIAL: &str = "dial tcp 10.42.0.17:8000 (llm.voice.svc.cluster.local): refused";

    #[test]
    fn errors_in_a_message_of_a_self_hosted_upstream_are_hidden() {
        for message in [
            json!({ "type": "error", "error": { "message": DIAL } }),
            json!({ "type": "Error", "description": DIAL }),
            json!({ "type": "speech.audio.error", "text": DIAL }),
            json!({ "error": DIAL }),
            json!({ "detail": DIAL }),
            json!({ "message": DIAL }),
            json!({ "type": "response.done", "response": {
                "id": "resp_1", "status_details": { "type": "failed", "error": { "message": DIAL } },
            }}),
            json!({ "type": "x.failed", "items": [{ "error": DIAL }, { "error": DIAL }] }),
        ] {
            let text = message.to_string();
            let hidden = private().hide_error(&text).expect("an error");
            assert!(
                !hidden.contains("10.42") && !hidden.contains("cluster"),
                "{hidden}"
            );
            let hidden: Value = serde_json::from_str(&hidden).unwrap();
            if message["type"] == "response.done" {
                assert_eq!(hidden["response"]["id"], "resp_1");
            }
            assert_eq!(upstream(|_| {}).unwrap().hide_error(&text), None);
        }
        assert!(private().hide_error(DIAL).is_some());
        let mut answer = json!({ "text": "private", "error": DIAL });
        assert_eq!(
            hide_errors(&mut answer),
            [json!({ "text": "private", "error": DIAL })]
        );
        let mut answer = json!({ "type": "x", "text": "private", "error": DIAL });
        assert_eq!(hide_errors(&mut answer), [json!(DIAL)]);
        let tool = json!({ "parameters": { "properties": { "error": { "type": "string" } } } });
        for message in [
            json!({ "type": "session.updated", "session": { "tools": [tool] } }),
            json!({ "type": "response.done", "response": { "error": null } }),
            json!({ "type": "response.output_text.delta", "delta": "an error" }),
        ] {
            assert_eq!(
                private().hide_error(&message.to_string()),
                None,
                "{message}"
            );
        }
    }

    #[test]
    fn errors_in_the_events_of_a_self_hosted_upstream_are_hidden() {
        let good = "id: 1\r\nevent: speech.audio.delta\r\ndata: {\"audio\":\"AAAA\"}\r\n\r\n";
        let done = "retry: 5\ndata:\ndata: [DONE]\n\n";
        for bad in [
            format!("data: {{\"type\":\"error\",\"error\":{{\"message\":\"{DIAL}\"}}}}\n\n"),
            format!("event: error\ndata: {{\"text\":\"{DIAL}\"}}\n\n"),
            format!("event: error\ndata: {DIAL}\n\n"),
            format!("data: {DIAL}\n\n"),
            format!("{DIAL}\n\n"),
            format!(": {DIAL}\n\n"),
            format!("id: 1\rdata: {DIAL}\n\n"),
            format!("data: {{\"type\":\"error\",\ndata: \"message\":\"{DIAL}\"}}\n\n"),
        ] {
            let events = format!("{good}{bad}{good}{done}");
            for whole in [true, false] {
                let mut is_error = false;
                let parts: Vec<&str> = match whole {
                    true => vec![&events],
                    false => events.split_inclusive('\n').collect(),
                };
                let shown: Vec<u8> = parts
                    .iter()
                    .flat_map(|part| {
                        let part = Bytes::copy_from_slice(part.as_bytes());
                        private().hide_errors_in_events(part, &mut is_error)
                    })
                    .collect();
                let shown = String::from_utf8(shown).unwrap();
                assert!(
                    !shown.contains("10.42") && !shown.contains("cluster"),
                    "{shown}"
                );
                assert!(shown.starts_with(good), "{shown}");
                assert!(shown.ends_with(&format!("{good}{done}")), "{shown}");
            }
            let public = upstream(|_| {}).unwrap();
            let same = public.hide_errors_in_events(events.clone().into(), &mut false);
            assert_eq!(same, events);
        }
    }

    #[test]
    fn only_a_public_provider_explains_its_errors() {
        let message = "no route to tts.internal (10.0.0.7) for sk-proj-0123456789";
        let public = upstream(|_| {}).unwrap();
        let expected = "no route to tts.internal (10.0.0.7) for [REDACTED]";
        assert_eq!(public.explain(StatusCode::BAD_REQUEST, message), expected);
        assert_eq!(public.close_reason(1011, message), expected);

        let private = private();
        for shown in [
            private.explain(StatusCode::BAD_REQUEST, message),
            private.close_reason(1011, message),
        ] {
            assert!(!shown.contains("internal"), "{shown}");
            assert!(!shown.contains("10.0.0.7"), "{shown}");
        }
    }
}
