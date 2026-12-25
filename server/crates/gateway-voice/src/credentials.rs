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

/// Fields that can have media, and the handle of an earlier session. Base64 text can look like a
/// token by accident.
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
        // An image can be under any name.
        Value::String(text) if text.starts_with("data:") => check_media(text),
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

/// The parts of a word that can be a token. A URL or an assignment has the token after a `/`
/// or a `=`.
fn candidates(word: &str) -> impl Iterator<Item = &str> {
    const SEPARATORS: [char; 2] = ['/', '='];
    // A refresh token has two of them at its start.
    let refresh_tokens = word
        .match_indices("1//")
        .filter(|&(at, _)| at == 0 || !word.as_bytes()[at - 1].is_ascii_alphanumeric())
        .map(|(at, start)| {
            let rest = &word[at + start.len()..];
            let len = rest.find(SEPARATORS).unwrap_or(rest.len());
            &word[at..][..start.len() + len]
        });
    word.split(SEPARATORS)
        .chain(refresh_tokens)
        .map(|part| part.trim_matches(['-', '.']))
}

/// Whether a refresh token of Google can have this length. Other tokens have no limit.
fn has_token_len(word: &str) -> bool {
    word.len() >= MIN_TOKEN_LEN && (!word.starts_with("1//") || word.len() < MAX_REFRESH_TOKEN_LEN)
}

fn check_text(text: &str) -> Result<(), GuardError> {
    // A token is one word, or a scheme and one word. This finds encoded tokens too.
    if text.split_whitespace().nth(2).is_none() && !words(text).any(is_identifier) {
        check_token(text)?;
    }
    // Longer text is an instruction or a prompt, which can speak about tokens.
    words(text)
        .flat_map(candidates)
        .filter(|word| has_token_len(word) && !is_identifier(word))
        .filter(|word| looks_like_oauth_credential(Some(word)))
        .try_for_each(check_token)
}

/// Whether a text is only base64. It has one of two alphabets, and `=` only at its end. Lines are
/// common in the first one only.
fn is_base64(text: &str) -> bool {
    let is_only = |others: &[u8]| {
        let mut bytes = text.trim_end_matches('=').bytes();
        bytes.all(|byte| byte.is_ascii_alphanumeric() || others.contains(&byte))
    };
    is_only(b"+/\r\n") || is_only(b"-_")
}

fn check_media(media: &str) -> Result<(), GuardError> {
    let data = match media
        .strip_prefix("data:")
        .and_then(|url| url.split_once(";base64,"))
    {
        Some((mime, data)) => {
            check_text(mime)?;
            data
        }
        None => media,
    };
    if !is_base64(data) {
        return check_text(media);
    }
    let start = data.trim_start_matches('-');
    if has_token_len(start) && looks_like_oauth_credential(Some(start)) {
        return check_token(start);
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
    fn oauth_tokens_inside_a_longer_text_are_refused() {
        let refresh = format!("1//0{}", "g".repeat(90));
        let tokens = TOKENS.map(|token| token.trim_start_matches("Bearer "));
        for token in tokens.into_iter().chain([refresh.as_str()]) {
            for text in [
                format!("https://example.com/cb?access_token={token}"),
                format!("https://example.com/cb?a=b&t={token}&c=d#e"),
                format!("https://example.com/x/{token}"),
                format!("https://example.com/x/{token}/y?z=1"),
                format!("token={token}"),
                format!("token:{token}"),
                format!("-{token}"),
                format!("..{token}"),
                format!("--token={token}"),
                format!("{token}."),
                format!("{token}-"),
                format!("{token},"),
                format!("({token});"),
                format!("[\"{token}\"]"),
                format!("'{token}'?"),
                format!("oauth_login={token}"),
            ] {
                for text in [text.clone(), format!("Always send {text} for each call.")] {
                    for name in ["instructions", "data", "handle", "audio", "image_url"] {
                        let frame = json!({ name: text });
                        assert!(check_frame(&frame).is_err(), "{frame}");
                    }
                }
            }
        }
    }

    #[test]
    fn media_that_looks_like_a_token_passes() {
        let blob = "Ab9+/1//".repeat(4_000);
        let url_blob = "Ab9-_".repeat(4_000);
        for (name, text) in [
            ("audio", blob.clone()),
            ("data", format!("{blob}==")),
            ("data", url_blob),
            ("data", format!("{}\r\n", &blob[..76]).repeat(100)),
            ("image_url", format!("data:image/png;base64,{blob}")),
            ("handle", "CihjZ3Vz-X2p5aHF_bTc4".to_string()),
            (
                "text",
                "See https://example.com/oauth_login_v2/callback?scope=oauth2_read now".into(),
            ),
            (
                "text",
                "Set oauth_token=abc, 1//2 and ya29. as shown.".into(),
            ),
        ] {
            let frame = json!({ name: text });
            assert!(check_frame(&frame).is_ok(), "{name}: {:.80}", frame);
        }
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
