//! OpenID Connect SSO client (Authorization Code Flow with PKCE S256).
//!
//! Fetches discovery metadata and JWKS over HTTPS (or loopback HTTP for dev/tests) with
//! `redirect::Policy::none()` and a 10-second timeout. Verifies ID token JWS signatures
//! (RS256/RS384/RS512, ES256/ES384) via `ring`, plus `iss`, `aud`, `exp`, `nbf`, `nonce`,
//! and optional `at_hash`.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use gateway_core::{is_secure_auth_url, OidcProviderConfig};
use reqwest::redirect::Policy;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::sync::Mutex;
use url::Url;

use crate::password::{ct_eq, random_token};

/// Pending login TTL in seconds (10 minutes).
pub const OIDC_PENDING_TTL_SECS: i64 = 10 * 60;
/// Discovery and JWKS cache TTL.
const CACHE_TTL: Duration = Duration::from_secs(60 * 60);
/// Outbound HTTP timeout for discovery, JWKS, and token exchange.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Default post-login console path.
pub const DEFAULT_NEXT_PATH: &str = "/ui/overview";
/// Clock skew allowance for `exp` / `nbf` claims.
const CLOCK_SKEW_SECS: i64 = 60;

/// Validate a post-login redirect target so open redirects, path traversal, and auth loops are impossible.
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if (n == "/ui" || n.starts_with("/ui/"))
                && !n.starts_with("//")
                && !n.starts_with("/\\")
                && !n.contains('\\')
                && !n.contains("..")
                && !n.to_ascii_lowercase().contains("%2e")
                && !n.to_ascii_lowercase().contains("%2f")
                && !n.to_ascii_lowercase().contains("%5c")
                && !n.chars().any(char::is_control) =>
        {
            n.to_string()
        }
        _ => DEFAULT_NEXT_PATH.to_string(),
    }
}

/// Errors produced during OIDC sign-in.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("OIDC provider error: {0}")]
    Provider(String),
    #[error("OIDC authentication rejected: {0}")]
    Rejected(&'static str),
}

/// Verified OIDC identity extracted from a validated ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
}

/// Authorization request details produced when starting an OIDC sign-in flow.
#[derive(Clone)]
pub struct OidcStart {
    pub authorization_url: String,
    pub state: String,
    pub binder: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub next_path: String,
}

impl fmt::Debug for OidcStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcStart")
            .field("authorization_url", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("binder", &"[REDACTED]")
            .field("pkce_verifier", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("next_path", &self.next_path)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenReply {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// Runtime OIDC provider client with cached discovery metadata and JWKS.
pub struct OidcClient {
    pub id: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    client_secret: String,
    pub redirect_url: String,
    pub scopes: Vec<String>,
    pub auto_provision: bool,
    http: reqwest::Client,
    discovery_cache: Mutex<Option<(DiscoveryDocument, Instant)>>,
    jwks_cache: Mutex<Option<(JwkSet, Instant)>>,
}

impl fmt::Debug for OidcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcClient")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_url", &self.redirect_url)
            .field("auto_provision", &self.auto_provision)
            .finish()
    }
}

impl OidcClient {
    pub fn from_config(
        config: &OidcProviderConfig,
        client_secret: String,
        external_urls: &[String],
    ) -> Result<Self, OidcError> {
        let redirect_url = config
            .effective_redirect_url(external_urls)
            .ok_or_else(|| OidcError::Provider("missing redirect_url and external_urls".into()))?;
        let scopes = if config.scopes.is_empty() {
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ]
        } else {
            config.scopes.clone()
        };
        let http = reqwest::ClientBuilder::new()
            .redirect(Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| OidcError::Provider(format!("http client init: {e}")))?;
        Ok(Self {
            id: config.id.clone(),
            display_name: config.effective_display_name().to_string(),
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            client_secret,
            redirect_url,
            scopes,
            auto_provision: config.auto_provision,
            http,
            discovery_cache: Mutex::new(None),
            jwks_cache: Mutex::new(None),
        })
    }

    async fn discovery(&self) -> Result<DiscoveryDocument, OidcError> {
        let mut cache = self.discovery_cache.lock().await;
        if let Some((doc, at)) = cache.as_ref() {
            if at.elapsed() < CACHE_TTL {
                return Ok(doc.clone());
            }
        }
        if !is_secure_auth_url(&self.issuer) {
            return Err(OidcError::Provider(
                "issuer must be https or loopback".into(),
            ));
        }
        let well_known = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&well_known)
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("discovery request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::Provider(format!(
                "discovery returned status {}",
                resp.status()
            )));
        }
        let doc: DiscoveryDocument = resp
            .json()
            .await
            .map_err(|e| OidcError::Provider(format!("discovery parse failed: {e}")))?;

        if doc.issuer != self.issuer {
            return Err(OidcError::Provider(
                "discovery issuer mismatch with configured issuer".into(),
            ));
        }
        for endpoint in [
            &doc.authorization_endpoint,
            &doc.token_endpoint,
            &doc.jwks_uri,
        ] {
            if !is_secure_auth_url(endpoint) {
                return Err(OidcError::Provider(
                    "discovery endpoint must be https or loopback".into(),
                ));
            }
        }
        *cache = Some((doc.clone(), Instant::now()));
        Ok(doc)
    }

    async fn jwks(&self, jwks_uri: &str, force_refresh: bool) -> Result<JwkSet, OidcError> {
        let mut cache = self.jwks_cache.lock().await;
        if !force_refresh {
            if let Some((set, at)) = cache.as_ref() {
                if at.elapsed() < CACHE_TTL {
                    return Ok(set.clone());
                }
            }
        }
        if !is_secure_auth_url(jwks_uri) {
            return Err(OidcError::Provider(
                "jwks_uri must be https or loopback".into(),
            ));
        }
        let resp = self
            .http
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("jwks request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::Provider(format!(
                "jwks returned status {}",
                resp.status()
            )));
        }
        let set: JwkSet = resp
            .json()
            .await
            .map_err(|e| OidcError::Provider(format!("jwks parse failed: {e}")))?;
        *cache = Some((set.clone(), Instant::now()));
        Ok(set)
    }

    /// Build the authorization redirect URL and PKCE/state/nonce/binder secrets.
    pub async fn start(&self, next: Option<&str>) -> Result<OidcStart, OidcError> {
        let doc = self.discovery().await?;
        let mut auth_url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| OidcError::Provider(format!("invalid authorization_endpoint: {e}")))?;

        let state = random_token(32);
        let binder = random_token(32);
        let nonce = random_token(32);
        let pkce_verifier = random_token(48);
        let pkce_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
        let scope = self.scopes.join(" ");

        auth_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_url)
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pkce_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(OidcStart {
            authorization_url: auth_url.to_string(),
            state,
            binder,
            pkce_verifier,
            nonce,
            next_path: safe_next(next),
        })
    }

    /// Exchange an authorization code for tokens and strictly verify the ID token.
    pub async fn exchange_and_verify(
        &self,
        code: &str,
        pkce_verifier: &str,
        expected_nonce: &str,
    ) -> Result<VerifiedOidcIdentity, OidcError> {
        let doc = self.discovery().await?;
        if !is_secure_auth_url(&doc.token_endpoint) {
            return Err(OidcError::Provider(
                "token_endpoint must be https or loopback".into(),
            ));
        }

        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", self.redirect_url.clone()),
            ("client_id", self.client_id.clone()),
            ("code_verifier", pkce_verifier.to_string()),
        ];
        if !self.client_secret.is_empty() {
            form.push(("client_secret", self.client_secret.clone()));
        }

        let resp = self
            .http
            .post(&doc.token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::Provider(format!("token exchange request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::Rejected("token endpoint rejected code"));
        }
        let reply: TokenReply = resp
            .json()
            .await
            .map_err(|e| OidcError::Provider(format!("token response parse failed: {e}")))?;
        let id_token = reply
            .id_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or(OidcError::Rejected("missing id_token"))?;

        let claims = self
            .verify_id_token(
                id_token,
                &doc.jwks_uri,
                expected_nonce,
                reply.access_token.as_deref(),
            )
            .await?;
        Ok(claims)
    }

    async fn verify_id_token(
        &self,
        jwt: &str,
        jwks_uri: &str,
        expected_nonce: &str,
        access_token: Option<&str>,
    ) -> Result<VerifiedOidcIdentity, OidcError> {
        let mut parts = jwt.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(OidcError::Rejected("malformed jwt"));
        };
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| OidcError::Rejected("invalid jwt header encoding"))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| OidcError::Rejected("invalid jwt header json"))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| OidcError::Rejected("invalid jwt payload encoding"))?;
        let payload: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| OidcError::Rejected("invalid jwt payload json"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| OidcError::Rejected("invalid jwt signature encoding"))?;

        let signed_data = format!("{header_b64}.{payload_b64}");

        let jwks = self.jwks(jwks_uri, false).await?;
        let mut verified =
            verify_signature_with_jwks(&jwks, &header, signed_data.as_bytes(), &sig_bytes);
        if !verified {
            // Refetch JWKS once in case the provider rotated keys.
            let refreshed = self.jwks(jwks_uri, true).await?;
            verified =
                verify_signature_with_jwks(&refreshed, &header, signed_data.as_bytes(), &sig_bytes);
        }
        if !verified {
            return Err(OidcError::Rejected("invalid id_token signature"));
        }

        // Verify issuer (exact match).
        let iss = payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(OidcError::Rejected("missing iss claim"))?;
        if iss != self.issuer {
            return Err(OidcError::Rejected("issuer mismatch"));
        }

        // Verify audience contains client_id (and azp matches client_id when multiple audiences).
        let (aud_ok, multi_aud) = match payload.get("aud") {
            Some(Value::String(s)) => (s == &self.client_id, false),
            Some(Value::Array(arr)) => (
                arr.iter()
                    .any(|v| v.as_str().is_some_and(|s| s == self.client_id)),
                arr.len() > 1,
            ),
            _ => (false, false),
        };
        if !aud_ok {
            return Err(OidcError::Rejected("audience mismatch"));
        }
        if multi_aud {
            let azp = payload
                .get("azp")
                .and_then(Value::as_str)
                .ok_or(OidcError::Rejected(
                    "missing azp claim for multi-audience token",
                ))?;
            if azp != self.client_id {
                return Err(OidcError::Rejected("azp mismatch"));
            }
        }

        // Verify expiry and not-before.
        let now = Utc::now().timestamp();
        let exp = payload
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(OidcError::Rejected("missing exp claim"))?;
        if now >= exp.saturating_add(CLOCK_SKEW_SECS) {
            return Err(OidcError::Rejected("id_token expired"));
        }
        if let Some(nbf) = payload.get("nbf").and_then(Value::as_i64) {
            if now.saturating_add(CLOCK_SKEW_SECS) < nbf {
                return Err(OidcError::Rejected("id_token not yet valid"));
            }
        }

        // Verify nonce in constant time.
        let nonce = payload
            .get("nonce")
            .and_then(Value::as_str)
            .ok_or(OidcError::Rejected("missing nonce claim"))?;
        if !ct_eq(nonce, expected_nonce) {
            return Err(OidcError::Rejected("nonce mismatch"));
        }

        // Verify at_hash if present.
        if let Some(expected_at_hash) = payload.get("at_hash").and_then(Value::as_str) {
            let at = access_token.ok_or(OidcError::Rejected("missing access_token for at_hash"))?;
            let actual = compute_at_hash(&header.alg, at)
                .ok_or(OidcError::Rejected("unsupported alg for at_hash"))?;
            if !ct_eq(&actual, expected_at_hash) {
                return Err(OidcError::Rejected("at_hash mismatch"));
            }
        }

        let sub = payload
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(OidcError::Rejected("missing sub claim"))?
            .to_string();

        let email_verified = match payload.get("email_verified") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
            _ => false,
        };
        let email = payload
            .get("email")
            .and_then(Value::as_str)
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());
        let display_name = ["name", "preferred_username"]
            .into_iter()
            .find_map(|k| {
                payload
                    .get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| if email_verified { email.clone() } else { None });

        Ok(VerifiedOidcIdentity {
            issuer: self.issuer.clone(),
            subject: sub,
            display_name,
            email,
            email_verified,
        })
    }
}

fn compute_at_hash(alg: &str, access_token: &str) -> Option<String> {
    let digest: Vec<u8> = match alg {
        "RS256" | "ES256" => Sha256::digest(access_token.as_bytes()).to_vec(),
        "RS384" | "ES384" => Sha384::digest(access_token.as_bytes()).to_vec(),
        "RS512" => Sha512::digest(access_token.as_bytes()).to_vec(),
        _ => return None,
    };
    Some(URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2]))
}

fn verify_signature_with_jwks(
    jwks: &JwkSet,
    header: &JwtHeader,
    message: &[u8],
    sig: &[u8],
) -> bool {
    jwks.keys.iter().any(|jwk| {
        if let Some(use_val) = jwk.key_use.as_deref() {
            if use_val != "sig" {
                return false;
            }
        }
        if let (Some(req_kid), Some(key_kid)) = (header.kid.as_deref(), jwk.kid.as_deref()) {
            if req_kid != key_kid {
                return false;
            }
        }
        if let Some(key_alg) = jwk.alg.as_deref() {
            if key_alg != header.alg {
                return false;
            }
        }
        verify_with_jwk(jwk, &header.alg, message, sig)
    })
}

fn verify_with_jwk(jwk: &Jwk, alg: &str, message: &[u8], sig: &[u8]) -> bool {
    match (jwk.kty.as_str(), alg) {
        ("RSA", "RS256" | "RS384" | "RS512") => {
            let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (URL_SAFE_NO_PAD.decode(n_b64), URL_SAFE_NO_PAD.decode(e_b64))
            else {
                return false;
            };
            let params: &signature::RsaParameters = match alg {
                "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                _ => return false,
            };
            let pk = RsaPublicKeyComponents { n, e };
            pk.verify(params, message, sig).is_ok()
        }
        ("EC", "ES256") => {
            if jwk.crv.as_deref() != Some("P-256") {
                return false;
            }
            verify_ec(jwk, &signature::ECDSA_P256_SHA256_FIXED, 32, message, sig)
        }
        ("EC", "ES384") => {
            if jwk.crv.as_deref() != Some("P-384") {
                return false;
            }
            verify_ec(jwk, &signature::ECDSA_P384_SHA384_FIXED, 48, message, sig)
        }
        _ => false,
    }
}

fn verify_ec(
    jwk: &Jwk,
    alg: &'static signature::EcdsaVerificationAlgorithm,
    coord_len: usize,
    message: &[u8],
    sig: &[u8],
) -> bool {
    let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref()) else {
        return false;
    };
    let (Ok(x), Ok(y)) = (URL_SAFE_NO_PAD.decode(x_b64), URL_SAFE_NO_PAD.decode(y_b64)) else {
        return false;
    };
    if x.len() != coord_len || y.len() != coord_len {
        return false;
    }
    let mut point = Vec::with_capacity(1 + coord_len * 2);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    UnparsedPublicKey::new(alg, point)
        .verify(message, sig)
        .is_ok()
}

/// Optional Arc wrapper helper to keep handlers concise.
pub type SharedOidcClient = Arc<OidcClient>;
