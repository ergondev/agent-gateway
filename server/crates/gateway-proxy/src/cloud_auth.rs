use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gateway_core::{
    contains_foreign_oauth_credential, contains_oauth_credential, is_oauth_token_value,
    CredentialKind, GuardError, ProviderKind, UpstreamConfig,
};
use hmac::{Hmac, Mac};
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::ProxyError;

type HmacSha256 = Hmac<Sha256>;
pub type HeaderPairs = Vec<(String, String)>;
pub type CloudAuthHeaders = (HeaderPairs, Vec<String>);

/// Credentials for AWS Bedrock SigV4 signing (`AWS4-HMAC-SHA256`).
#[derive(Clone)]
pub struct BedrockCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub region: String,
    pub service: String,
}

impl BedrockCredentials {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: None,
            region: region.into(),
            service: "bedrock".to_string(),
        }
    }

    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    pub fn with_service(mut self, service: impl Into<String>) -> Self {
        self.service = service.into();
        self
    }

    pub fn secrets(&self) -> Vec<&str> {
        let mut out = vec![self.access_key_id.as_str(), self.secret_access_key.as_str()];
        if let Some(tok) = self.session_token.as_deref() {
            out.push(tok);
        }
        out
    }
}

impl fmt::Debug for BedrockCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BedrockCredentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

/// Formats a `SystemTime` into AWS SigV4 `(amz_date, date_stamp)` pairs:
/// e.g. `("20261225T040000Z", "20261225")`.
pub fn format_amz_datetime(time: SystemTime) -> (String, String) {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3600;
    let minute = (time_of_day % 3600) / 60;
    let second = time_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Howard Hinnant's `civil_from_days` algorithm (proleptic Gregorian calendar).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| ProxyError::CloudAuth(format!("HMAC initialization error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn canonical_query_string(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, true), aws_uri_encode(&v, true)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Signs an HTTP request for AWS Bedrock using pure-Rust SigV4 (`AWS4-HMAC-SHA256`).
/// Returns the headers to inject onto the outbound request:
/// `host`, `x-amz-date`, `x-amz-content-sha256`, optional `x-amz-security-token`, and `authorization`.
pub fn sign_bedrock_request(
    creds: &BedrockCredentials,
    method: &str,
    url: &Url,
    extra_headers: &BTreeMap<String, String>,
    body: &[u8],
    timestamp: SystemTime,
) -> Result<Vec<(String, String)>, ProxyError> {
    if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
        return Err(ProxyError::CloudAuth(
            "Bedrock access_key_id and secret_access_key must not be empty".to_string(),
        ));
    }
    if creds.region.trim().is_empty() {
        return Err(ProxyError::CloudAuth(
            "Bedrock region must not be empty".to_string(),
        ));
    }

    let (amz_date, date_stamp) = format_amz_datetime(timestamp);
    let payload_hash = sha256_hex(body);

    let host = match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_string(),
        (None, _) => {
            return Err(ProxyError::CloudAuth(
                "Bedrock request URL must contain a host".to_string(),
            ))
        }
    };

    let mut canonical_headers_map = BTreeMap::new();
    for (k, v) in extra_headers {
        let lower = k.trim().to_ascii_lowercase();
        let normalized_val = v.split_whitespace().collect::<Vec<_>>().join(" ");
        canonical_headers_map.insert(lower, normalized_val);
    }
    canonical_headers_map.insert("host".to_string(), host.clone());
    canonical_headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    canonical_headers_map.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(ref session_token) = creds.session_token {
        canonical_headers_map.insert("x-amz-security-token".to_string(), session_token.clone());
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(canonical_headers_map.len());
    for (k, v) in &canonical_headers_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_uri = aws_uri_encode(url.path(), false);
    let canonical_uri = if canonical_uri.is_empty() {
        "/".to_string()
    } else {
        canonical_uri
    };
    let canonical_query = canonical_query_string(url);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        creds.region, creds.service
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, creds.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, creds.service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    let mut out = vec![
        ("host".to_string(), host),
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("authorization".to_string(), authorization),
    ];
    if let Some(ref session_token) = creds.session_token {
        out.push(("x-amz-security-token".to_string(), session_token.clone()));
    }
    Ok(out)
}

/// Pluggable token provider trait for Google Vertex AI scoped Bearer tokens.
pub trait VertexTokenProvider: Send + Sync {
    fn access_token(&self)
        -> Pin<Box<dyn Future<Output = Result<String, ProxyError>> + Send + '_>>;
}

/// Static token provider for Vertex AI (useful for pre-scoped tokens and tests).
pub struct StaticVertexTokenProvider {
    token: String,
}

impl StaticVertexTokenProvider {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl fmt::Debug for StaticVertexTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticVertexTokenProvider")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl VertexTokenProvider for StaticVertexTokenProvider {
    fn access_token(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<String, ProxyError>> + Send + '_>> {
        let token = self.token.clone();
        Box::pin(async move {
            if token.trim().is_empty() {
                return Err(ProxyError::CloudAuth(
                    "Vertex AI access token must not be empty".to_string(),
                ));
            }
            check_vertex_token(&token)?;
            Ok(token)
        })
    }
}

/// Vertex AI takes Google access tokens. A login of another vendor must never go there.
fn check_vertex_token(token: &str) -> Result<(), ProxyError> {
    refuse_if(
        contains_foreign_oauth_credential(token),
        ProviderKind::VertexAi,
        "the access token is an OAuth credential of another vendor",
    )
}

fn refuse_if(is_forbidden: bool, provider: ProviderKind, reason: &str) -> Result<(), ProxyError> {
    if is_forbidden {
        return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
            provider: provider.as_str().to_string(),
            message: reason.to_string(),
        }));
    }
    Ok(())
}

/// Selects which header carries the upstream provider API key behind Cloudflare AI Gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudflareProviderAuthHeader {
    AuthorizationBearer,
    XApiKey,
    XGoogApiKey,
}

/// Authentication configuration for Cloudflare AI Gateway (`cf-aig-authorization` + provider key).
#[derive(Clone)]
pub struct CloudflareAiGatewayAuth {
    pub gateway_token: String,
    pub provider_api_key: Option<String>,
    pub provider_auth_header: CloudflareProviderAuthHeader,
}

impl CloudflareAiGatewayAuth {
    pub fn new(gateway_token: impl Into<String>) -> Self {
        Self {
            gateway_token: gateway_token.into(),
            provider_api_key: None,
            provider_auth_header: CloudflareProviderAuthHeader::AuthorizationBearer,
        }
    }

    pub fn with_provider_key(
        mut self,
        provider_api_key: impl Into<String>,
        header: CloudflareProviderAuthHeader,
    ) -> Self {
        self.provider_api_key = Some(provider_api_key.into());
        self.provider_auth_header = header;
        self
    }

    /// Returns headers to inject for Cloudflare AI Gateway requests, plus secret values to redact.
    pub fn build_headers(&self) -> Result<CloudAuthHeaders, ProxyError> {
        if self.gateway_token.trim().is_empty() {
            return Err(ProxyError::CloudAuth(
                "Cloudflare AI Gateway token must not be empty".to_string(),
            ));
        }

        refuse_if(
            contains_oauth_credential(&self.gateway_token),
            ProviderKind::CloudflareAiGateway,
            "the gateway token is an OAuth or aisg_ credential",
        )?;

        let mut headers = vec![(
            "cf-aig-authorization".to_string(),
            format!("Bearer {}", self.gateway_token),
        )];
        let mut secrets = vec![self.gateway_token.clone()];

        if let Some(ref key) = self.provider_api_key {
            if !key.trim().is_empty() {
                refuse_if(
                    contains_oauth_credential(key),
                    ProviderKind::CloudflareAiGateway,
                    "the provider key is an OAuth or aisg_ credential",
                )?;
                let (name, value) = match self.provider_auth_header {
                    CloudflareProviderAuthHeader::AuthorizationBearer => {
                        ("authorization".to_string(), format!("Bearer {key}"))
                    }
                    CloudflareProviderAuthHeader::XApiKey => ("x-api-key".to_string(), key.clone()),
                    CloudflareProviderAuthHeader::XGoogApiKey => {
                        ("x-goog-api-key".to_string(), key.clone())
                    }
                };
                headers.push((name, value));
                secrets.push(key.clone());
            }
        }

        Ok((headers, secrets))
    }
}

impl fmt::Debug for CloudflareAiGatewayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareAiGatewayAuth")
            .field("gateway_token", &"[REDACTED]")
            .field(
                "provider_api_key",
                &self.provider_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("provider_auth_header", &self.provider_auth_header)
            .finish()
    }
}

/// Pluggable AI-scoped cloud authentication hook attached per upstream name.
#[derive(Clone)]
pub enum CloudAuthHook {
    Bedrock(BedrockCredentials),
    VertexAi(Arc<dyn VertexTokenProvider>),
    CloudflareAiGateway(CloudflareAiGatewayAuth),
}

impl CloudAuthHook {
    fn provider(&self) -> ProviderKind {
        match self {
            Self::Bedrock(_) => ProviderKind::Bedrock,
            Self::VertexAi(_) => ProviderKind::VertexAi,
            Self::CloudflareAiGateway(_) => ProviderKind::CloudflareAiGateway,
        }
    }

    /// Adds the sign-in headers to an upstream request. Returns the credentials in them.
    pub(crate) async fn authorize(
        &self,
        upstream: &UpstreamConfig,
        method: &Method,
        url: &Url,
        headers: &mut HeaderMap,
        body: &[u8],
    ) -> Result<Vec<String>, ProxyError> {
        if upstream.credential_kind != CredentialKind::AiCloudSso
            || upstream.provider != self.provider()
        {
            return Err(ProxyError::CloudAuth(format!(
                "the {} hook needs an upstream of this provider with credential_kind \"ai_cloud_sso\", but \"{}\" is not one",
                self.provider().as_str(),
                upstream.name
            )));
        }
        let (pairs, secrets) = match self {
            Self::Bedrock(credentials) => {
                let secrets: Vec<String> = credentials
                    .secrets()
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                // AWS secrets are random text, so only a complete token counts here.
                refuse_if(
                    secrets.iter().any(|secret| is_oauth_token_value(secret)),
                    ProviderKind::Bedrock,
                    "an AWS credential is an OAuth or aisg_ credential",
                )?;
                let signed_too = headers
                    .get(CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(|value| (CONTENT_TYPE.to_string(), value.to_string()))
                    .into_iter()
                    .collect();
                let pairs = sign_bedrock_request(
                    credentials,
                    method.as_str(),
                    url,
                    &signed_too,
                    body,
                    SystemTime::now(),
                )?;
                (pairs, secrets)
            }
            Self::VertexAi(provider) => {
                let token = provider.access_token().await?;
                check_vertex_token(&token)?;
                let header = ("authorization".to_string(), format!("Bearer {token}"));
                (vec![header], vec![token])
            }
            Self::CloudflareAiGateway(auth) => auth.build_headers()?,
        };
        for (name, value) in pairs {
            let (Ok(header), Ok(mut value)) =
                (HeaderName::try_from(&name), HeaderValue::try_from(value))
            else {
                return Err(ProxyError::CloudAuth(format!(
                    "the header \"{name}\" is not valid"
                )));
            };
            value.set_sensitive(true);
            headers.insert(header, value);
        }
        Ok(secrets)
    }
}

impl fmt::Debug for CloudAuthHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bedrock(creds) => f.debug_tuple("Bedrock").field(creds).finish(),
            Self::VertexAi(_) => f.debug_tuple("VertexAi").field(&"[PROVIDER]").finish(),
            Self::CloudflareAiGateway(cfg) => {
                f.debug_tuple("CloudflareAiGateway").field(cfg).finish()
            }
        }
    }
}
