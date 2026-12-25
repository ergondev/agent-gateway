//! Removes the credentials and the address of an upstream from what the client receives.

use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use gateway_core::{
    address_scope, is_localhost_name, redact_secrets, AddressScope, UpstreamConfig,
};
use serde_json::Value;
use url::{form_urlencoded, Url};

use crate::passthrough::HEADER_ALLOWLIST;

const REDACTED: &str = "[REDACTED]";
const MIN_SECRET_BYTES: usize = 4;
/// A shorter value, such as the key `EMPTY` of a local server, can be a normal word in an answer.
const MIN_OPAQUE_BYTES: usize = 16;

/// Name endings that only a private network resolves.
const PRIVATE_ZONES: &[&str] = &[
    ".internal",
    ".local",
    ".svc",
    ".lan",
    ".intranet",
    ".corp",
    ".home.arpa",
];

/// The values that an upstream must not repeat to the client.
#[derive(Default)]
pub(crate) struct Secrets {
    /// Every configured value. All of them are removed from error text.
    all: Vec<String>,
    /// Long values without spaces. An answer cannot contain them by chance, so they are removed from
    /// answers too.
    opaque: Vec<String>,
    host: Option<String>,
}

impl Secrets {
    /// `sign_in` has the credentials that the configuration of the upstream does not hold.
    pub fn new(upstream: &UpstreamConfig, sign_in: &[String]) -> Self {
        let mut secrets = Self {
            host: upstream
                .base_url
                .as_deref()
                .and_then(|url| Url::parse(url).ok())
                .and_then(|url| url.host_str().map(str::to_ascii_lowercase)),
            ..Self::default()
        };
        for (name, value) in &upstream.headers {
            let name = name.trim().to_ascii_lowercase();
            secrets.add(value, !HEADER_ALLOWLIST.contains(&name.as_str()));
        }
        for value in upstream.api_key.iter().chain(sign_in) {
            secrets.add(value, true);
        }
        secrets
    }

    fn add(&mut self, value: &str, is_credential: bool) {
        let value = value.trim();
        self.add_forms(value, is_credential);
        // An upstream can repeat the key without `Bearer`, or one part of `token="..."`.
        if let Some((_, key)) = value.split_once(char::is_whitespace) {
            self.add_forms(key.trim(), is_credential);
        }
        for part in value.split([' ', '\t', ';', ',', '=', '"']) {
            if part.len() >= MIN_OPAQUE_BYTES {
                self.add_forms(part, is_credential);
            }
        }
    }

    /// Adds the value as it is, and as it looks in JSON and in a URL.
    fn add_forms(&mut self, value: &str, is_credential: bool) {
        if value.len() < MIN_SECRET_BYTES {
            return;
        }
        let quoted = Value::from(value).to_string();
        let json = quoted.trim_matches('"').to_string();
        let slashes = json.replace('/', "\\/");
        let query = form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let is_opaque = is_credential
            && value.len() >= MIN_OPAQUE_BYTES
            && !value.contains(char::is_whitespace);
        for form in [value.to_string(), json, slashes, query] {
            if is_opaque && !self.opaque.contains(&form) {
                self.opaque.push(form.clone());
            }
            if !self.all.contains(&form) {
                self.all.push(form);
            }
        }
    }

    /// Cleans text that explains a failure. It removes every configured value, every known token format
    /// and internal addresses.
    pub fn redact_error_text(&self, text: &str) -> String {
        // An escape such as `\u002b` hides a value from a text search, so look at the decoded strings.
        let decoded = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|mut json| self.redact_json(&mut json).then(|| json.to_string()));
        let all: Vec<&str> = self.all.iter().map(String::as_str).collect();
        let text = redact_secrets(decoded.as_deref().unwrap_or(text), &all);
        self.redact_addresses(&text)
    }

    fn redact_json(&self, json: &mut Value) -> bool {
        match json {
            Value::String(text) => {
                let mut changed = false;
                for secret in &self.all {
                    if text.contains(secret.as_str()) {
                        *text = text.replace(secret.as_str(), REDACTED);
                        changed = true;
                    }
                }
                changed
            }
            Value::Array(items) => items
                .iter_mut()
                .fold(false, |changed, item| self.redact_json(item) | changed),
            Value::Object(fields) => fields
                .values_mut()
                .fold(false, |changed, field| self.redact_json(field) | changed),
            Value::Null | Value::Bool(_) | Value::Number(_) => false,
        }
    }

    fn redact_addresses(&self, text: &str) -> String {
        let in_address = |c: char| c.is_ascii_alphanumeric() || ".-_:[]".contains(c);
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find(in_address) {
            let (before, tail) = rest.split_at(start);
            let (word, after) = tail.split_at(tail.find(|c| !in_address(c)).unwrap_or(tail.len()));
            out.push_str(before);
            out.push_str(if self.is_internal_address(word) {
                REDACTED
            } else {
                word
            });
            rest = after;
        }
        out.push_str(rest);
        out
    }

    fn is_internal_address(&self, word: &str) -> bool {
        let word = word.trim_end_matches(['.', ':']);
        let ip = word
            .parse::<SocketAddr>()
            .map(|address| address.ip())
            .or_else(|_| word.trim_matches(['[', ']']).parse::<IpAddr>());
        if let Ok(ip) = ip {
            return address_scope(ip) != AddressScope::Public;
        }
        let name = word.split(':').next().unwrap_or(word).to_ascii_lowercase();
        let name = name.trim_end_matches('.');
        self.host.as_deref() == Some(name)
            || is_localhost_name(name)
            || name.contains(".svc.")
            || PRIVATE_ZONES.iter().any(|zone| name.ends_with(zone))
    }

    /// Cleans an error body and shortens it to `max_bytes`. `complete` is false when the upstream sent
    /// more than the gateway read.
    pub fn redact_error_body(&self, mut body: Vec<u8>, complete: bool, max_bytes: usize) -> Bytes {
        if !complete {
            // The end can hold the first part of a secret, which no search finds.
            let partial = self
                .all
                .iter()
                .flat_map(|secret| (1..secret.len()).map(move |len| &secret.as_bytes()[..len]))
                .filter(|start| body.ends_with(start))
                .map(<[u8]>::len)
                .max();
            body.truncate(body.len() - partial.unwrap_or(0));
        }
        let mut text = self.redact_error_text(&String::from_utf8_lossy(&body));
        let mut end = max_bytes.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.into()
    }

    pub fn filter(&self) -> SecretFilter {
        let mut patterns: Vec<Vec<u8>> = self
            .opaque
            .iter()
            .map(|secret| secret.as_bytes().to_vec())
            .collect();
        patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
        let mut starts = [false; 256];
        for first in patterns.iter().filter_map(|pattern| pattern.first()) {
            starts[usize::from(*first)] = true;
        }
        SecretFilter {
            patterns,
            starts,
            held: Vec::new(),
        }
    }
}

/// Removes the opaque secrets from a body that arrives in parts. It holds bytes back only while they
/// can be the start of a secret.
pub(crate) struct SecretFilter {
    /// The longest one is first.
    patterns: Vec<Vec<u8>>,
    /// The bytes that a pattern starts with.
    starts: [bool; 256],
    held: Vec<u8>,
}

impl SecretFilter {
    pub fn push(&mut self, part: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(part);
        self.release(false)
    }

    /// Returns the bytes that are still held at the end of the body.
    pub fn finish(&mut self) -> Vec<u8> {
        self.release(true)
    }

    /// Cleans a text that is complete.
    pub fn clean(&mut self, text: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(text);
        self.release(true)
    }

    fn release(&mut self, is_end: bool) -> Vec<u8> {
        let body = std::mem::take(&mut self.held);
        let mut out = Vec::with_capacity(body.len());
        let mut at = 0;
        while let Some(skip) = body[at..]
            .iter()
            .position(|byte| self.starts[usize::from(*byte)])
        {
            out.extend_from_slice(&body[at..at + skip]);
            at += skip;
            let rest = &body[at..];
            let found = self.patterns.iter().find(|pattern| {
                rest.starts_with(pattern) || (!is_end && pattern.starts_with(rest))
            });
            match found {
                Some(pattern) if pattern.len() > rest.len() => {
                    self.held = rest.to_vec();
                    return out;
                }
                Some(pattern) => {
                    out.extend_from_slice(REDACTED.as_bytes());
                    at += pattern.len();
                }
                None => {
                    out.push(body[at]);
                    at += 1;
                }
            }
        }
        out.extend_from_slice(&body[at..]);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use gateway_core::{CredentialKind, ProviderKind, Track};

    use super::*;

    const KEY: &str = "local-key/with+odd_chars-123456";

    fn secrets() -> Secrets {
        let upstream = UpstreamConfig {
            name: "u".to_string(),
            provider: ProviderKind::LocalLlm,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: None,
            api_key: Some(KEY.to_string()),
            base_url: Some("https://llm.example.com/v1".to_string()),
            headers: BTreeMap::from([
                (
                    "x-tenant-auth".to_string(),
                    "Token opaque-tenant-value-1".to_string(),
                ),
                ("x-short".to_string(), "Bearer abcd1234".to_string()),
                (
                    "anthropic-beta".to_string(),
                    "prompt-caching-2024-07-31".to_string(),
                ),
            ]),
            enabled: true,
        };
        Secrets::new(&upstream, &["signed-in-session-token".to_string()])
    }

    #[test]
    fn error_text_has_no_configured_value_in_any_form() {
        let secrets = secrets();
        for leak in [
            KEY.to_string(),
            KEY.replace('/', "\\/"),
            KEY.replace('+', "%2B").replace('/', "%2F"),
            format!("{{\"error\":\"{}\"}}", KEY.replace('+', "\\u002b")),
            "opaque-tenant-value-1".to_string(),
            "Token opaque-tenant-value-1".to_string(),
            "abcd1234".to_string(),
            "prompt-caching-2024-07-31".to_string(),
            "signed-in-session-token".to_string(),
        ] {
            let clean = secrets.redact_error_text(&leak);
            assert!(clean.contains(REDACTED), "{leak} -> {clean}");
            for value in [
                "odd_chars",
                "opaque-tenant",
                "abcd1234",
                "caching",
                "session",
            ] {
                assert!(!clean.contains(value), "{leak} -> {clean}");
            }
        }
    }

    #[test]
    fn error_text_has_no_internal_address() {
        let secrets = secrets();
        for (text, clean) in [
            (
                "dial tcp 10.0.0.5:8000: connection refused",
                "dial tcp [REDACTED] connection refused",
            ),
            (
                "POST http://vllm.ai.svc.cluster.local:8000/v1 failed",
                "POST http://[REDACTED]/v1 failed",
            ),
            ("no route to [fd00::1]:80.", "no route to [REDACTED]"),
            ("lookup db.internal", "lookup [REDACTED]"),
            ("llm.example.com is down", "[REDACTED] is down"),
            ("bind localhost:1234", "bind [REDACTED]"),
            (
                "see https://platform.openai.com/docs at 12:30:00, error std::io",
                "see https://platform.openai.com/docs at 12:30:00, error std::io",
            ),
        ] {
            assert_eq!(secrets.redact_error_text(text), clean);
        }
    }

    #[test]
    fn a_cut_error_body_never_ends_with_a_part_of_a_secret() {
        let secrets = secrets();
        for cut in 1..KEY.len() {
            let body = format!("{} {}", KEY.repeat(3), &KEY[..cut]);
            let clean = secrets.redact_error_body(body.into_bytes(), false, 1024);
            assert_eq!(clean, format!("{} ", REDACTED.repeat(3)), "cut at {cut}");
        }
        let long = secrets.redact_error_body("é".repeat(100).into_bytes(), true, 33);
        assert_eq!(long, "é".repeat(16));
    }

    #[test]
    fn the_filter_finds_a_secret_across_parts_and_changes_nothing_else() {
        let secrets = secrets();
        let body =
            format!("local-key text {KEY}, local-ke, abcd1234, prompt-caching-2024-07-31 loc");
        let clean = body.replace(KEY, REDACTED);
        for size in 1..body.len() {
            let mut filter = secrets.filter();
            let mut out = Vec::new();
            for part in body.as_bytes().chunks(size) {
                out.extend(filter.push(part));
            }
            out.extend(filter.finish());
            assert_eq!(String::from_utf8(out).unwrap(), clean, "part size {size}");
        }
    }
}
