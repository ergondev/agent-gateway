//! Finds credentials that a client sends.
//!
//! The gateway signs in to every upstream with its own key, and never forwards a credential of the
//! client. A consumer OAuth token is an error all the same, because its owner expects it to work,
//! and only an official SDK or CLI may use it.

use axum::http::header::SEC_WEBSOCKET_PROTOCOL;
use axum::http::HeaderMap;
use gateway_core::{assert_direct_http_allowed, GuardError, OAuthGuardInput};
use serde_json::Value;

/// Names that hold a credential in a frame, in lower case and with `_` for `-`.
const CREDENTIAL_KEYS: [&str; 13] = [
    "access_token",
    "api_key",
    "apikey",
    "authorization",
    "client_secret",
    "id_token",
    "oauth_token",
    "proxy_authorization",
    "refresh_token",
    "single_use_token",
    "x_api_key",
    "x_goog_api_key",
    "xi_api_key",
];

/// Media, names of tools, and the handle of an earlier session. Base64 text can look like a token
/// by accident.
const NOT_CREDENTIAL_KEYS: [&str; 7] = [
    "audio",
    "data",
    "enum",
    "handle",
    "image_url",
    "name",
    "required",
];

/// Whether a header with this name can hold a credential for a provider.
pub(crate) fn can_hold_credential(name: &str) -> bool {
    // Browsers put keys into the list of WebSocket protocols. The WebSocket key is random, and the
    // `cf-access-` headers are for the proxy in front of the gateway.
    name == "sec-websocket-protocol"
        || (["auth", "key", "secret", "token"]
            .iter()
            .any(|part| name.contains(part))
            && name != "sec-websocket-key"
            && !name.starts_with("cf-access-"))
}

/// A token can have this many parts with a `.` between them: a JWT has three, and a JWE has five.
const MAX_TOKEN_PARTS: usize = 5;

/// Refuses OAuth tokens in the headers of a request or a WebSocket upgrade.
pub(crate) fn check_headers(headers: &HeaderMap) -> Result<(), GuardError> {
    for (name, value) in headers {
        if can_hold_credential(name.as_str()) {
            let value = String::from_utf8_lossy(value.as_bytes());
            check_header(name.as_str(), &value)?;
            if name == SEC_WEBSOCKET_PROTOCOL {
                check_protocols(&value)?;
            }
        }
    }
    Ok(())
}

/// Finds tokens inside the name of a WebSocket protocol.
///
/// A browser cannot set headers, so it sends `openai-insecure-api-key.<key>` as a protocol. The
/// guard takes that for one word, and looks only at the start of it.
fn check_protocols(protocols: &str) -> Result<(), GuardError> {
    for protocol in protocols.split(',') {
        for (dot, _) in protocol.match_indices('.') {
            let rest = &protocol[dot + 1..];
            // Without an end, a long header with many dots would cost quadratic time.
            let mut dots = rest.match_indices('.').skip(MAX_TOKEN_PARTS - 1);
            let end = dots.next().map_or(rest.len(), |(end, _)| end);
            check_header(SEC_WEBSOCKET_PROTOCOL.as_str(), &rest[..end])?;
        }
    }
    Ok(())
}

fn check_header(name: &str, value: &str) -> Result<(), GuardError> {
    assert_direct_http_allowed(&OAuthGuardInput {
        provider: "voice".to_string(),
        headers: [(name.to_string(), value.to_string())].into(),
        ..OAuthGuardInput::default()
    })
}

/// Refuses OAuth tokens in the query of a request.
pub(crate) fn check_query(query: &str) -> Result<(), GuardError> {
    assert_direct_http_allowed(&OAuthGuardInput {
        provider: "voice".to_string(),
        base_url: Some(format!("https://client.invalid/?{query}")),
        ..OAuthGuardInput::default()
    })
}

/// Refuses a string in the first frame of a session that is an OAuth token, under any name.
pub(crate) fn check_first_frame(frame: &Value) -> Result<(), GuardError> {
    match frame {
        // A token is one word, or a scheme and one word. Longer text is an instruction or a prompt.
        Value::String(text) if text.split_whitespace().count() <= 2 => {
            assert_direct_http_allowed(&OAuthGuardInput {
                provider: "voice".to_string(),
                api_key: Some(text.clone()),
                ..OAuthGuardInput::default()
            })
        }
        Value::Array(items) => items.iter().try_for_each(check_first_frame),
        Value::Object(fields) => fields
            .iter()
            .filter(|(name, _)| !NOT_CREDENTIAL_KEYS.contains(&name.as_str()))
            .try_for_each(|(_, value)| check_first_frame(value)),
        _ => Ok(()),
    }
}

/// Finds a credential field in a frame. Providers accept some of them, and would then bill an
/// account that the gateway does not control.
///
/// A field with an object is not a credential. Tool schemas have those.
pub(crate) fn has_credential(frame: &Value) -> bool {
    match frame {
        Value::Array(items) => items.iter().any(has_credential),
        Value::Object(fields) => fields.iter().any(|(name, value)| match value {
            Value::String(text) => {
                let name = name.to_ascii_lowercase().replace('-', "_");
                !text.is_empty() && CREDENTIAL_KEYS.contains(&name.as_str())
            }
            nested => has_credential(nested),
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};
    use serde_json::json;

    use super::*;

    const TOKENS: [&str; 5] = [
        "aisg_abcdefghijklmnop",
        "Bearer ya29.a0AfB_byC1234567890",
        "sk-ant-oat01-abcdefghijklmnop",
        "gho_abcdefghijklmnopqrstuvwxyz",
        // A JWT with a `scope` claim.
        "eyJhbGciOiJSUzI1NiJ9.eyJzY29wZSI6Im9wZW5pZCJ9.c2lnbmF0dXJl",
    ];

    fn headers(name: &'static str, value: &str) -> HeaderMap {
        let value = HeaderValue::from_str(value).unwrap();
        [(HeaderName::from_static(name), value)]
            .into_iter()
            .collect()
    }

    #[test]
    fn oauth_tokens_in_headers_are_refused() {
        for name in [
            "authorization",
            "x-goog-api-key",
            "xi-api-key",
            "x-forwarded-access-token",
            "sec-websocket-protocol",
        ] {
            for token in TOKENS {
                assert!(
                    check_headers(&headers(name, token)).is_err(),
                    "{name}: {token}"
                );
            }
        }
    }

    #[test]
    fn oauth_tokens_in_a_websocket_protocol_are_refused() {
        for token in TOKENS {
            let token = token.trim_start_matches("Bearer ");
            for protocols in [
                format!("realtime, openai-insecure-api-key.{token}, openai-beta.realtime-v1"),
                format!("a.b.c.{token}"),
                format!("token, {token}"),
            ] {
                let headers = headers("sec-websocket-protocol", &protocols);
                assert!(check_headers(&headers).is_err(), "{protocols}");
            }
        }
        for protocols in [
            "realtime, openai-insecure-api-key.sk-proj-abcdefgh, openai-beta.realtime-v1",
            "realtime",
        ] {
            let headers = headers("sec-websocket-protocol", protocols);
            assert!(check_headers(&headers).is_ok(), "{protocols}");
        }
    }

    #[test]
    fn a_long_protocol_header_takes_linear_time() {
        let headers = headers("sec-websocket-protocol", &".a".repeat(20_000));
        let start = std::time::Instant::now();
        assert!(check_headers(&headers).is_ok());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn other_headers_do_not_matter() {
        for (name, value) in [
            ("authorization", "Bearer agw_0123456789abcdef"),
            ("sec-websocket-key", "1//4567890123456789012=="),
            ("cf-access-token", TOKENS[4]),
            ("user-agent", "oauth_client/1.0"),
        ] {
            assert!(check_headers(&headers(name, value)).is_ok(), "{name}");
        }
    }

    #[test]
    fn oauth_tokens_in_the_query_are_refused() {
        for query in [
            "access_token=abc",
            "model=x&key=ya29.a0AfB_byC1234567890",
            "model=aisg_abcdefghijklmnop",
            "x=ya29%252Ea0AfB_byC1234567890",
        ] {
            assert!(check_query(query).is_err(), "{query}");
        }
        assert!(check_query("model=gpt-realtime-2.1&key=agw_0123").is_ok());
        assert!(check_query("").is_ok());
    }

    #[test]
    fn oauth_tokens_in_the_first_frame_are_refused_under_any_name() {
        for token in TOKENS {
            let frame = json!({ "type": "auth", "nested": [{ "value": token }] });
            assert!(check_first_frame(&frame).is_err(), "{token}");
        }
    }

    #[test]
    fn normal_first_frames_pass() {
        let frame = json!({
            "type": "session.update",
            "session": {
                "type": "realtime",
                "model": "gpt-realtime-2.1",
                "instructions": "Never read out oauth_ tokens or ya29. strings.",
                "tools": [{
                    "type": "function",
                    "name": "oauth_login",
                    "parameters": {
                        "type": "object",
                        "properties": { "access_token": { "type": "string" } },
                        "required": ["oauth_token"],
                    },
                }],
            },
            "audio": "1//AAAA",
        });
        assert!(check_first_frame(&frame).is_ok());
        assert!(!has_credential(&frame));
    }

    #[test]
    fn credential_fields_are_found_at_any_depth() {
        for frame in [
            json!({ "text": " ", "xi_api_key": "sk_abc" }),
            json!({ "text": " ", "xi-api-key": "sk_abc" }),
            json!({ "Authorization": "Bearer abc" }),
            json!({ "session": { "tools": [{ "headers": { "X-Api-Key": "abc" } }] } }),
        ] {
            assert!(has_credential(&frame), "{frame}");
        }
        assert!(!has_credential(&json!({ "text": "hello", "api_key": "" })));
    }
}
