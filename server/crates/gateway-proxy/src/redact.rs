//! Removes the credentials and the address of an upstream from what the client receives.

use std::cmp::Reverse;
use std::net::{IpAddr, SocketAddr};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use gateway_core::{
    address_scope, is_localhost_name, percent_decode_once, redact_secrets, AddressScope,
    UpstreamConfig,
};
use serde_json::Value;
use url::{form_urlencoded, Url};

use crate::inspect::is_credential_key;
use crate::passthrough::HEADER_ALLOWLIST;

const REDACTED: &str = "[REDACTED]";
const MIN_SECRET_BYTES: usize = 4;
/// A shorter value, such as the key `EMPTY` of a local server, can be a normal word in an answer.
const MIN_OPAQUE_BYTES: usize = 16;
/// More text of an error goes out in parts.
const MAX_HELD_ERROR_BYTES: usize = 64 * 1024;
/// A longer word is neither an address nor a token.
const MAX_WORD_BYTES: usize = 8 * 1024;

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

/// The values that an upstream must not repeat to the client. The longest ones are first, because a short
/// value can be a part of a longer one.
#[derive(Default)]
pub(crate) struct Secrets {
    /// Every configured value. All of them are removed from error text.
    all: Vec<String>,
    /// Long values without spaces. An answer cannot contain them by chance, so they are removed from
    /// answers too.
    opaque: Vec<String>,
    /// The values that are a JSON number, array or object. An upstream can repeat them without quotes.
    documents: Vec<Value>,
    host: Option<String>,
}

impl Secrets {
    /// `sign_in` has the credentials that the configuration of the upstream does not hold.
    pub fn new(upstream: &UpstreamConfig, sign_in: &[String]) -> Self {
        let base_url = upstream.base_url.as_deref();
        let url = base_url.and_then(|url| Url::parse(url).ok());
        let mut secrets = Self {
            host: url
                .as_ref()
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
        if let Some(url) = &url {
            secrets.add_login(url);
        }
        for values in [&mut secrets.all, &mut secrets.opaque] {
            values.sort_by_key(|value| Reverse(value.len()));
        }
        secrets
    }

    /// Adds the user name and password of a URL. The HTTP client sends them as `Authorization: Basic`.
    fn add_login(&mut self, url: &Url) {
        let user = percent_decode_once(url.username());
        let password = percent_decode_once(url.password().unwrap_or_default());
        if user.is_empty() && password.is_empty() {
            return;
        }
        self.add(&STANDARD.encode(format!("{user}:{password}")), true);
        // Some services take the key as the user name.
        self.add(
            if password.is_empty() {
                &user
            } else {
                &password
            },
            true,
        );
    }

    fn add(&mut self, value: &str, is_credential: bool) {
        let value = value.trim();
        self.add_forms(value, is_credential);
        if value.len() >= MIN_SECRET_BYTES {
            let document = serde_json::from_str(value).unwrap_or_default();
            if matches!(
                document,
                Value::Number(_) | Value::Array(_) | Value::Object(_)
            ) {
                self.documents.push(document);
            }
        }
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
        let json = &quoted[1..quoted.len() - 1];
        // PHP, .NET and Gson also escape one of the characters of base64 text.
        let [slash, plus, equals] = [('/', "\\/"), ('+', "\\u002B"), ('=', "\\u003d")]
            .map(|(plain, escape)| json.replace(plain, escape));
        let query = form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let is_opaque = is_credential
            && value.len() >= MIN_OPAQUE_BYTES
            && !value.contains(char::is_whitespace);
        let forms = [value.to_string(), json.to_string(), slash, plus, equals];
        for form in forms.into_iter().chain([query]) {
            if is_opaque && !self.opaque.contains(&form) {
                self.opaque.push(form.clone());
            }
            if !self.all.contains(&form) {
                self.all.push(form);
            }
        }
    }

    /// Cleans text that explains a failure. It removes every configured value, every known token format
    /// and internal addresses. JSON stays valid.
    pub fn redact_error_text(&self, text: &str) -> String {
        let clean = self.redact_text(text);
        let Ok(mut json) = serde_json::from_str::<Value>(text) else {
            return clean;
        };
        // An escape such as `\u002b` hides a value from a text search, and a value such as `true` is also
        // JSON syntax. In both cases the client gets the decoded document.
        if self.redact_json(&mut json) || clean != text || text.contains("\\u") {
            json.to_string()
        } else {
            clean
        }
    }

    /// Does the same for text that is not a complete JSON document.
    pub fn redact_text(&self, text: &str) -> String {
        let all: Vec<&str> = self.all.iter().map(String::as_str).collect();
        self.redact_addresses(&redact_secrets(text, &all))
    }

    /// Cleans the start of a text, and returns it. The end stays in `text`, because it can be the first
    /// part of a secret, of a token or of an address, which no search finds.
    pub fn redact_start(&self, text: &mut Vec<u8>) -> String {
        let mut filter = SecretFilter::new(&self.all);
        let mut clean = filter.push(text);
        let is_in_word = |byte: &&u8| byte.is_ascii_graphic() && !b"\"'<>()".contains(byte);
        let word = clean.iter().rev().take_while(is_in_word).count();
        let mut end = clean.len() - if word > MAX_WORD_BYTES { 0 } else { word };
        // The last character can be incomplete too.
        if let Err(error) = std::str::from_utf8(&clean[..end]) {
            if error.error_len().is_none() {
                end = error.valid_up_to();
            }
        }
        *text = clean.split_off(end);
        text.append(&mut filter.take_held());
        self.redact_text(&String::from_utf8_lossy(&clean))
    }

    /// Returns whether it changed the document.
    fn redact_json(&self, json: &mut Value) -> bool {
        if self.documents.contains(json) {
            *json = REDACTED.into();
            return true;
        }
        match json {
            Value::String(text) => {
                let clean = self.redact_text(text);
                let is_changed = clean != *text;
                *text = clean;
                is_changed
            }
            Value::Array(items) => items
                .iter_mut()
                .fold(false, |changed, item| self.redact_json(item) | changed),
            Value::Object(fields) => {
                let mut is_changed = false;
                for (name, mut value) in std::mem::take(fields) {
                    if value.is_string() && is_credential_key(&name) {
                        value = REDACTED.into();
                        is_changed = true;
                    } else {
                        is_changed |= self.redact_json(&mut value);
                    }
                    let clean = self.redact_text(&name);
                    is_changed |= clean != name;
                    fields.insert(clean, value);
                }
                is_changed
            }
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
        let mut text = if complete {
            self.redact_error_text(&String::from_utf8_lossy(&body))
        } else {
            self.redact_start(&mut body)
        };
        let mut end = max_bytes.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.into()
    }

    /// The filter for answers.
    pub fn filter(&self) -> SecretFilter {
        SecretFilter::new(&self.opaque)
    }

    pub fn part_cleaner(&self) -> PartCleaner {
        PartCleaner {
            filter: self.filter(),
            error_text: Vec::new(),
        }
    }
}

/// Cleans a payload that passes in parts. Only an error gets the full redaction. An answer can contain
/// a short value or a local address by chance, so it loses only the opaque values.
pub(crate) struct PartCleaner {
    pub filter: SecretFilter,
    /// The end of an error that did not go out yet.
    error_text: Vec<u8>,
}

impl PartCleaner {
    pub fn push(&mut self, secrets: &Secrets, part: &[u8], is_error: bool) -> Vec<u8> {
        if !is_error {
            return self.filter.push(part);
        }
        self.error_text.append(&mut self.filter.take_held());
        self.error_text.extend_from_slice(part);
        if self.error_text.len() <= MAX_HELD_ERROR_BYTES {
            return Vec::new();
        }
        secrets.redact_start(&mut self.error_text).into_bytes()
    }

    /// Returns the bytes that are still held at the end of the payload.
    pub fn finish(&mut self, secrets: &Secrets, is_error: bool) -> Vec<u8> {
        if !is_error {
            return self.filter.finish();
        }
        let text = std::mem::take(&mut self.error_text);
        secrets
            .redact_text(&String::from_utf8_lossy(&text))
            .into_bytes()
    }
}

/// Removes secrets from a body that arrives in parts. It holds bytes back only while they can be the
/// start of a secret.
pub(crate) struct SecretFilter {
    /// The longest one is first.
    patterns: Vec<Vec<u8>>,
    /// The bytes that a pattern starts with.
    starts: [bool; 256],
    held: Vec<u8>,
}

impl SecretFilter {
    /// `values` has the longest one first.
    fn new(values: &[String]) -> Self {
        let mut starts = [false; 256];
        for first in values.iter().filter_map(|value| value.bytes().next()) {
            starts[usize::from(first)] = true;
        }
        Self {
            patterns: values.iter().map(|v| v.as_bytes().to_vec()).collect(),
            starts,
            held: Vec::new(),
        }
    }

    /// Takes the bytes that can be the start of a secret.
    pub fn take_held(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }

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

    fn with_values(api_key: &str, base_url: &str, headers: &[(&str, &str)]) -> Secrets {
        let upstream = UpstreamConfig {
            name: "u".to_string(),
            provider: ProviderKind::LocalLlm,
            track: Track::DirectHttp,
            credential_kind: CredentialKind::ApiKey,
            auth_mode: None,
            api_key: Some(api_key.to_string()),
            base_url: Some(base_url.to_string()),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            enabled: true,
        };
        Secrets::new(&upstream, &[])
    }

    #[test]
    fn a_cut_body_shows_no_part_of_a_secret_that_repeats_its_own_start() {
        for key in [
            "opaque-key-1234567-o",
            "opaque-key-1234-opaque-key",
            "abcabcabcabcabcabcabc",
            "ab+c/ab+c/ab+c/ab+c/a",
        ] {
            let secrets = with_values(key, "https://llm.example.com", &[]);
            for form in [key.to_string(), key.replace('+', "\\u002B")] {
                for cut in 1..=form.len() {
                    let body = format!("{{\"error\":\"{}", &form[..cut]);
                    let clean = secrets.redact_error_body(body.into_bytes(), false, 1024);
                    let clean = String::from_utf8(clean.to_vec()).unwrap();
                    let shown = clean
                        .strip_prefix("{\"error\":\"")
                        .unwrap()
                        .replace(REDACTED, "");
                    assert_eq!(shown, "", "{form} cut at {cut}");
                }
            }
        }
    }

    #[test]
    fn a_short_value_inside_a_key_does_not_hide_the_rest_of_the_key() {
        let secrets = with_values(
            "tenant-1-secret-part",
            "https://llm.example.com",
            &[("x-tenant", "tenant-1")],
        );
        for text in [
            "bad key tenant-1-secret-part",
            r#"{"error":"bad key tenant-1-secret-part"}"#,
        ] {
            let clean = secrets.redact_error_text(text);
            assert!(!clean.contains("secret-part"), "{clean}");
        }
    }

    #[test]
    fn a_setting_in_a_header_does_not_break_a_json_error() {
        let secrets = with_values(
            KEY,
            "https://llm.example.com",
            &[
                ("cf-aig-skip-cache", "true"),
                ("cf-aig-cache-ttl", "3600"),
                ("cf-aig-metadata", r#"{"team": "internal-7"}"#),
            ],
        );
        let error = r#"{"error":{"message":"the ttl is 3600","retry":true,"ttl":3600,"wait":36001,"meta":{"team":"internal-7"}}}"#;
        let clean = secrets.redact_error_text(error);
        assert_eq!(
            serde_json::from_str::<Value>(&clean).unwrap(),
            serde_json::json!({ "error": {
                "message": "the ttl is [REDACTED]",
                "retry": true,
                "ttl": "[REDACTED]",
                "wait": 36001,
                "meta": "[REDACTED]",
            } })
        );
    }

    #[test]
    fn json_does_not_hide_a_secret_in_a_key_or_a_repeated_field() {
        let secrets = with_values(KEY, "https://llm.example.com", &[]);
        let escaped = KEY.replace('-', "\\u002d");
        for (text, clean) in [
            (
                format!(r#"{{"error":"{escaped}","error":"x"}}"#),
                r#"{"error":"x"}"#,
            ),
            (format!(r#"{{"{escaped}":1}}"#), r#"{"[REDACTED]":1}"#),
            (
                r#"{"Session-Token":"any text"}"#.to_string(),
                r#"{"Session-Token":"[REDACTED]"}"#,
            ),
            // A document without a secret stays as it is.
            (r#"{"b": 1, "a": "x"}"#.to_string(), r#"{"b": 1, "a": "x"}"#),
        ] {
            assert_eq!(secrets.redact_error_text(&text), clean);
        }
    }

    #[test]
    fn a_password_in_the_base_url_is_a_secret() {
        let secrets = with_values(
            KEY,
            "https://gateway:pass%2Bword-of-the-operator@llm.example.com",
            &[],
        );
        // gateway:pass+word-of-the-operator
        let basic = "Z2F0ZXdheTpwYXNzK3dvcmQtb2YtdGhlLW9wZXJhdG9y";
        for secret in ["pass+word-of-the-operator", basic] {
            assert_eq!(secrets.redact_error_text(secret), REDACTED);
            let answer = secrets.filter().clean(format!("a {secret} b").as_bytes());
            assert_eq!(answer, format!("a {REDACTED} b").as_bytes());
        }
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
