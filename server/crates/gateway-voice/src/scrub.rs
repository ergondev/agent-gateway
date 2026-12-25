//! Removes the credentials of the gateway from what an upstream sends.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gateway_core::redact_secrets;

const REDACTED: &[u8] = b"[REDACTED]";

/// Shorter values would match normal content by accident.
const MIN_SECRET_LEN: usize = 4;

/// The least length of a value from a header, and of a part of one.
pub(crate) const MIN_HEADER_SECRET_LEN: usize = 8;

/// Values that must never reach a client or a log.
pub(crate) struct Secrets {
    /// The longest first, because one can be a part of another.
    values: Vec<String>,
    /// The first bytes of all values.
    starts: [bool; 256],
}

impl Secrets {
    pub(crate) fn new(mut values: Vec<String>) -> Self {
        values.retain(|value| value.len() >= MIN_SECRET_LEN);
        // JSON can have other characters for the same value.
        for at in 0..values.len() {
            let quoted = serde_json::Value::from(values[at].as_str()).to_string();
            let escaped = quoted[1..quoted.len() - 1].to_string();
            values.push(escaped.replace('/', "\\/"));
            values.push(escaped);
        }
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        values.dedup();
        let mut starts = [false; 256];
        for value in &values {
            starts[usize::from(value.as_bytes()[0])] = true;
        }
        Self { values, starts }
    }

    /// Removes all credentials from an error text, also those of others.
    pub(crate) fn redact(&self, text: &str) -> String {
        let values: Vec<&str> = self.values.iter().map(String::as_str).collect();
        redact_secrets(text, &values)
    }

    /// Removes the values from complete content, and changes nothing else.
    pub(crate) fn clean(&self, mut content: Vec<u8>) -> Vec<u8> {
        self.clean_part(&mut content, true)
    }

    /// Removes the values from a part of a stream, and returns what can go on.
    ///
    /// `held` has the bytes that did not go on yet. The start of a value stays there until the next
    /// part shows if it is one, so a value in two parts cannot pass. That is always less than the
    /// longest value.
    pub(crate) fn clean_part(&self, held: &mut Vec<u8>, is_last: bool) -> Vec<u8> {
        let mut clean = Vec::with_capacity(held.len());
        let (mut copied, mut at) = (0, 0);
        while at < held.len() {
            let rest = &held[at..];
            if !self.starts[usize::from(rest[0])] {
                at += 1;
                continue;
            }
            let mut values = self.values.iter().map(String::as_bytes);
            let can_grow = |value: &[u8]| value.len() > rest.len() && value.starts_with(rest);
            if !is_last && values.clone().any(can_grow) {
                break;
            }
            match values.find(|value| rest.starts_with(value)) {
                Some(value) => {
                    clean.extend_from_slice(&held[copied..at]);
                    clean.extend_from_slice(REDACTED);
                    at += value.len();
                    copied = at;
                }
                None => at += 1,
            }
        }
        clean.extend_from_slice(&held[copied..at]);
        held.drain(..at);
        clean
    }
}

/// The value of a header, and the credentials inside it. An upstream can repeat a credential without
/// its scheme or the name of its cookie.
pub(crate) fn header_secrets(value: &str) -> Vec<String> {
    let mut secrets = vec![value.to_string()];
    let parts = value.split(|c: char| c.is_whitespace() || matches!(c, ';' | ','));
    for part in parts {
        secrets.push(part.to_string());
        if let Some((_, assigned)) = part.split_once('=') {
            secrets.push(assigned.trim_matches('"').to_string());
        }
        let decoded = STANDARD.decode(part).ok();
        let login = decoded.and_then(|login| String::from_utf8(login).ok());
        if let Some((_, password)) = login.as_deref().and_then(|login| login.split_once(':')) {
            secrets.push(password.to_string());
        }
    }
    secrets.retain(|secret| secret.len() >= MIN_HEADER_SECRET_LEN);
    secrets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> Secrets {
        let values = ["secret-1", "Bearer secret-1", "secret-1-longer", "x"];
        Secrets::new(values.map(str::to_string).into())
    }

    #[test]
    fn a_value_in_any_parts_is_removed() {
        let content = b"\xff secret-1, Bearer secret-1 secret-1-longer secret-1-long x sec";
        let expected = b"\xff [REDACTED], [REDACTED] [REDACTED] [REDACTED]-long x sec";
        let secrets = secrets();
        assert_eq!(secrets.clean(content.to_vec()), expected);
        for size in 1..content.len() {
            let mut held = Vec::new();
            let mut clean = Vec::new();
            for part in content.chunks(size) {
                held.extend_from_slice(part);
                clean.extend(secrets.clean_part(&mut held, false));
                assert!(held.len() < "Bearer secret-1".len());
            }
            clean.extend(secrets.clean_part(&mut held, true));
            assert_eq!(clean, expected, "parts of {size}");
        }
    }

    #[test]
    fn normal_content_is_not_held_back() {
        let mut held = b"data: {}\n\n".to_vec();
        assert_eq!(secrets().clean_part(&mut held, false), b"data: {}\n\n");
        assert!(held.is_empty());
    }

    #[test]
    fn the_credentials_in_a_header_are_found() {
        for (header, expected) in [
            ("Bearer plainsecret", "plainsecret"),
            ("theme=dark; session=\"cookiesecret\"", "cookiesecret"),
            ("Basic dXNlcjpwYXNzd29yZDE=", "password1"),
            ("hunter22222", "hunter22222"),
        ] {
            let secrets = header_secrets(header);
            assert!(secrets.contains(&header.to_string()), "{secrets:?}");
            assert!(secrets.contains(&expected.to_string()), "{secrets:?}");
            assert!(!secrets.iter().any(|secret| secret == "Bearer"));
        }
    }
}
