//! Auth-header and API-key redaction for stored transcript metadata.
//!
//! Policy: redact authentication headers, cookies, API keys, and sensitive query parameters ONLY.
//! Never drop, truncate, or alter user/assistant transcript content.

use std::collections::BTreeMap;

use gateway_core::redact_secrets;
use http::HeaderMap;

pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Header names whose values are always replaced with `[REDACTED]` before persistence.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "anthropic-api-key",
    "cf-aig-authorization",
    "x-auth-key",
    "x-auth-token",
    "x-auth-secret",
    "x-access-token",
    "x-gateway-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-session-id",
    "cookie",
    "set-cookie",
    "xi-api-key",
];

/// Query parameter names whose values are replaced with `[REDACTED]` in stored request paths.
const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "x_api_key",
    "x-auth-key",
    "access_token",
    "oauth_token",
    "id_token",
    "refresh_token",
    "token",
    "authorization",
    "auth",
    "bearer",
    "secret",
    "client_secret",
    "sig",
    "signature",
    "password",
    "passwd",
    "pwd",
    "credential",
    "credentials",
];

pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("authorization")
        || lower.ends_with("-secret")
        || lower.ends_with("-token")
        || lower.ends_with("-key")
}

/// Converts an `http::HeaderMap` into a sorted map with auth headers and secret-shaped header
/// values redacted.
pub fn redact_header_map(headers: &HeaderMap) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in headers {
        let key = name.as_str().to_ascii_lowercase();
        let entry = out.entry(key.clone()).or_default();
        if is_sensitive_header_name(&key) {
            entry.push(REDACTED_VALUE.to_string());
        } else {
            let raw = value
                .to_str()
                .map(|s| redact_secrets(s, &[]))
                .unwrap_or_else(|_| "<non-utf8>".to_string());
            entry.push(raw);
        }
    }
    out
}

/// Redacts an already-parsed header map (for external/legacy dual-track ingestion).
pub fn redact_headers_btree(
    headers: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, values) in headers {
        let key = name.trim().to_ascii_lowercase();
        let entry = out.entry(key.clone()).or_default();
        if is_sensitive_header_name(&key) {
            for _ in values {
                entry.push(REDACTED_VALUE.to_string());
            }
        } else {
            for v in values {
                entry.push(redact_secrets(v, &[]));
            }
        }
    }
    out
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Redacts sensitive query parameter values in a path+query string while keeping the path intact.
pub fn redact_path_query(path: &str, query: Option<&str>) -> String {
    let (base_path, inline_query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let effective_query = query
        .filter(|s| !s.is_empty())
        .or_else(|| inline_query.filter(|s| !s.is_empty()));
    let Some(q) = effective_query else {
        return base_path.to_string();
    };
    let redacted_pairs: Vec<String> = q
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                let decoded_key = percent_decode_lossy(k).trim().to_ascii_lowercase();
                if SENSITIVE_QUERY_PARAMS.contains(&decoded_key.as_str())
                    || decoded_key.contains("token")
                    || decoded_key.contains("secret")
                    || decoded_key.contains("api_key")
                    || decoded_key.contains("api-key")
                {
                    format!("{k}={REDACTED_VALUE}")
                } else {
                    format!("{k}={}", redact_secrets(v, &[]))
                }
            } else {
                let decoded = percent_decode_lossy(pair);
                let redacted = redact_secrets(&decoded, &[]);
                if redacted != decoded {
                    redacted
                } else {
                    let lower = decoded.trim().to_ascii_lowercase();
                    if SENSITIVE_QUERY_PARAMS.contains(&lower.as_str())
                        || lower.contains("token")
                        || lower.contains("secret")
                        || lower.contains("api_key")
                        || lower.contains("api-key")
                    {
                        REDACTED_VALUE.to_string()
                    } else {
                        pair.to_string()
                    }
                }
            }
        })
        .collect();
    format!("{base_path}?{}", redacted_pairs.join("&"))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn redacts_auth_headers_and_preserves_safe_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer agw_secret"),
        );
        headers.insert("x-api-key", HeaderValue::from_static("sk-ant-123456"));
        headers.insert("xi-api-key", HeaderValue::from_static("xi-secret"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("x-request-id", HeaderValue::from_static("req-42"));

        let redacted = redact_header_map(&headers);
        assert_eq!(redacted["authorization"], vec![REDACTED_VALUE]);
        assert_eq!(redacted["x-api-key"], vec![REDACTED_VALUE]);
        assert_eq!(redacted["xi-api-key"], vec![REDACTED_VALUE]);
        assert_eq!(redacted["content-type"], vec!["application/json"]);
        assert_eq!(redacted["x-request-id"], vec!["req-42"]);
    }

    #[test]
    fn redacts_sensitive_query_params_only() {
        let p = redact_path_query(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            Some("alt=sse&key=AIzaSySecretKey123"),
        );
        assert_eq!(
            p,
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=[REDACTED]"
        );
    }

    #[test]
    fn redacts_percent_encoded_and_standalone_query_secrets() {
        let p = redact_path_query(
            "/v1/realtime?api%5Fkey=secret-1&sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456&alt=sse",
            None,
        );
        assert_eq!(p, "/v1/realtime?api%5Fkey=[REDACTED]&[REDACTED]&alt=sse");
    }
}
