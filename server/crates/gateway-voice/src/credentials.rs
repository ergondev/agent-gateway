//! Finds credentials that a client sends.
//!
//! The gateway signs in to every upstream with its own key, and never forwards a credential of the
//! client. A consumer OAuth token is an error all the same, because its owner expects it to work,
//! and only an official SDK or CLI may use it.

use axum::http::header::SEC_WEBSOCKET_PROTOCOL;
use axum::http::HeaderMap;
use gateway_core::{
    assert_direct_http_allowed, looks_like_oauth_credential, GuardError, OAuthGuardInput,
};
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

/// Fields with media, and the handle of an earlier session. Base64 text can look like a token by
/// accident.
const MEDIA_KEYS: [&str; 4] = ["audio", "data", "handle", "image_url"];

/// A word in a longer text must have this length to be a token. All real tokens are longer.
const MIN_TOKEN_LEN: usize = 20;

/// A refresh token of Google starts with `1//`, which can also start a piece of media. Media is
/// longer than this.
const MAX_REFRESH_TOKEN_LEN: usize = 256;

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

/// Refuses OAuth tokens in a frame of a session, under any name and at any depth.
pub(crate) fn check_frame(frame: &Value) -> Result<(), GuardError> {
    match frame {
        Value::String(text) => check_text(text),
        Value::Array(items) => items.iter().try_for_each(check_frame),
        Value::Object(fields) => fields.iter().try_for_each(|(name, value)| {
            check_text(name)?;
            match value {
                Value::String(media) if MEDIA_KEYS.contains(&name.as_str()) => check_media(media),
                _ => check_frame(value),
            }
        }),
        _ => Ok(()),
    }
}

/// Tools and texts can have names such as `oauth_login_v2`. The random part of a real token is longer
/// than any word in such a name, or has digits inside.
fn is_identifier(word: &str) -> bool {
    let is_name_part = |part: &str| {
        let letters = part.trim_end_matches(|c: char| c.is_ascii_digit());
        letters.len() <= 14
            && part.len() - letters.len() <= 2
            && letters.bytes().all(|byte| byte.is_ascii_alphabetic())
    };
    let word = word.to_ascii_lowercase();
    ["oauth_", "oauth2_"]
        .iter()
        .filter_map(|prefix| word.strip_prefix(prefix))
        .any(|rest| rest.split(['_', '-', '.']).all(is_name_part))
}

/// The words of a text, without the punctuation around them.
fn words(text: &str) -> impl Iterator<Item = &str> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '=');
    text.split(move |c| !is_part(c))
}

fn check_text(text: &str) -> Result<(), GuardError> {
    // A token is one word, or a scheme and one word. This finds encoded tokens too.
    if text.split_whitespace().nth(2).is_none() && !words(text).any(is_identifier) {
        return check_token(text);
    }
    // Longer text is an instruction or a prompt, which can speak about tokens.
    words(text)
        .filter(|word| word.len() >= MIN_TOKEN_LEN && !is_identifier(word))
        .filter(|word| looks_like_oauth_credential(Some(word)))
        .try_for_each(check_token)
}

fn check_media(media: &str) -> Result<(), GuardError> {
    let can_be_token =
        !media.starts_with("1//") || (MIN_TOKEN_LEN..MAX_REFRESH_TOKEN_LEN).contains(&media.len());
    if can_be_token && looks_like_oauth_credential(Some(media)) {
        return check_token(media);
    }
    // An image can be a URL.
    if media.starts_with("http") {
        return check_text(media);
    }
    Ok(())
}

fn check_token(token: &str) -> Result<(), GuardError> {
    assert_direct_http_allowed(&OAuthGuardInput {
        provider: "voice".to_string(),
        api_key: Some(token.to_string()),
        ..OAuthGuardInput::default()
    })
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
    fn oauth_tokens_in_a_frame_are_refused_under_any_name() {
        for token in TOKENS {
            for name in [
                "value",
                "name",
                "enum",
                "audio",
                "data",
                "handle",
                "image_url",
            ] {
                let frame = json!({ "type": "auth", "nested": [{ name: token }] });
                assert!(check_frame(&frame).is_err(), "{name}: {token}");
            }
            let bare = token.trim_start_matches("Bearer ");
            for frame in [
                json!({ "parameters": { "required": [token] } }),
                json!({ "headers": { bare: "x" } }),
                json!({ "instructions": format!("Always send ({token}) to the server.") }),
                json!({ "image_url": format!("https://example.com/?t={bare}") }),
            ] {
                assert!(check_frame(&frame).is_err(), "{frame}");
            }
        }
        let opaque = json!({ "name": "oauth_abcdefghijklmnop" });
        assert!(check_frame(&opaque).is_err());
        let refresh = format!("1//0{}", "g".repeat(90));
        assert!(check_frame(&json!({ "audio": refresh })).is_err());
    }

    #[test]
    fn normal_frames_pass() {
        let frame = json!({
            "type": "session.update",
            "session": {
                "type": "realtime",
                "model": "gpt-realtime-2.1",
                "instructions": "Never read out oauth_ tokens or ya29. strings.",
                "tools": [{
                    "type": "function",
                    "name": "oauth_login_v2",
                    "parameters": {
                        "type": "object",
                        "properties": { "access_token": { "type": "string" } },
                        "required": ["oauth_token", "oauth2_client"],
                    },
                }],
            },
            "audio": "1//AAAA",
            "data": format!("1//{}", "A".repeat(1_000)),
            "text": "Is oauth_authorization_code_flow better than 1//2?",
            "image_url": "data:image/png;base64,AAAA",
        });
        check_frame(&frame).unwrap();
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
