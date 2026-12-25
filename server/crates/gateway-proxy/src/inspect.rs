//! One pass over a JSON request body. It finds the model names and refuses OAuth credentials, and it
//! does not build the document in memory.

use std::fmt;

use gateway_core::{
    contains_oauth_credential, is_oauth_token_value, percent_decode_fully, GuardError,
};
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

use crate::error::ProxyError;

const MAX_JSON_NESTING_DEPTH: usize = 64;
const MAX_MODELS: usize = 64;
const MAX_MODEL_NAME_BYTES: usize = 2048;
/// Limit for all values below credential keys together. The search in them is slow, so a body with more
/// is refused.
const MAX_CREDENTIAL_BYTES: usize = 1024 * 1024;

/// A longer key is not a credential key, also when most of it is separators.
const MAX_CREDENTIAL_KEY_BYTES: usize = 64;

/// JSON keys for credentials, in lowercase and without separators.
const CREDENTIAL_KEYS: &[&str] = &[
    "accesstoken",
    "anthropicapikey",
    "apikey",
    "auth",
    "authorization",
    "authorizationtoken",
    "authtoken",
    "bearer",
    "bearertoken",
    "cfaigauthorization",
    "clientsecret",
    "cookie",
    "credential",
    "credentials",
    "idtoken",
    "oauthtoken",
    "password",
    "proxyauthorization",
    "refreshtoken",
    "secret",
    "sessionkey",
    "sessiontoken",
    "setcookie",
    "token",
    "xapikey",
    "xgoogapikey",
];

/// The models that a request body names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RequestBodyInspection {
    pub model: Option<String>,
    pub models: Vec<String>,
    /// Models declared directly on entries of top-level `tools[]` (e.g., hosted advisor or image tools).
    pub tool_models: Vec<String>,
}

/// Checks a JSON request body and returns its models.
pub fn inspect_request_body_json(body: &[u8]) -> Result<RequestBodyInspection, ProxyError> {
    if body.is_empty() {
        return Ok(RequestBodyInspection::default());
    }
    if body.starts_with(b"\xEF\xBB\xBF") {
        return Err(ProxyError::InvalidRequest(
            "JSON request body must not start with a UTF-8 BOM".to_string(),
        ));
    }
    let mut scan = Scan::default();
    let mut json = serde_json::Deserializer::from_slice(body);
    let root = Element {
        scan: &mut scan,
        place: Place::Root,
        depth: 0,
    };
    let result = root.deserialize(&mut json).and_then(|()| json.end());
    if scan.has_credential {
        return Err(ProxyError::Guard(GuardError::OAuthOnDirectHttp {
            provider: "direct_http".to_string(),
            message: "the JSON body contains an OAuth or aisg_ credential".to_string(),
        }));
    }
    result.map_err(|e| ProxyError::InvalidRequest(format!("invalid JSON request body: {e}")))?;
    Ok(scan.found)
}

/// An upper limit for the number of keys and values in a JSON text, without a parse.
pub(crate) fn json_size_bound(body: &[u8]) -> usize {
    let mut count = 1;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in body {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b',' | b':' | b'[' | b'{' => count += 1,
                _ => {}
            }
        }
    }
    count
}

#[derive(Default)]
struct Scan {
    found: RequestBodyInspection,
    has_model: bool,
    has_models: bool,
    has_tools: bool,
    has_credential: bool,
    /// Length of the values below credential keys so far.
    credential_bytes: usize,
}

/// Where a value is in the document.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Root,
    Model,
    Models,
    ModelsEntry,
    Tools,
    ToolsEntry,
    ToolModel,
    /// Below a key such as `api_key`. An object does not pass it on, because a tool schema can describe
    /// a parameter with such a name.
    Credential,
    Other,
}

struct Element<'a> {
    scan: &'a mut Scan,
    place: Place,
    depth: usize,
}

impl Element<'_> {
    fn check_type<E: Error>(&self) -> Result<(), E> {
        match self.place {
            Place::Root => Err(E::custom("the body must be an object")),
            Place::Model => Err(E::custom("\"model\" must be a string")),
            Place::Models | Place::ModelsEntry => {
                Err(E::custom("\"models\" must be an array of strings"))
            }
            Place::Tools
            | Place::ToolsEntry
            | Place::ToolModel
            | Place::Credential
            | Place::Other => Ok(()),
        }
    }

    fn check_depth<E: Error>(&self) -> Result<usize, E> {
        if self.depth == MAX_JSON_NESTING_DEPTH {
            return Err(E::custom(format!(
                "nesting depth is more than {MAX_JSON_NESTING_DEPTH}"
            )));
        }
        Ok(self.depth + 1)
    }
}

impl<'de> DeserializeSeed<'de> for Element<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Element<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        match self.place {
            Place::Model => Ok(()),
            _ => self.check_type(),
        }
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        self.check_type()
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        self.check_type()
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        self.check_type()
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        self.check_type()
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<(), E> {
        let has_credential = match self.place {
            Place::Credential => {
                self.scan.credential_bytes += value.len();
                self.scan.credential_bytes > MAX_CREDENTIAL_BYTES
                    || contains_oauth_credential(value)
            }
            _ => {
                is_oauth_token_value(value)
                    || (is_url_string(value) && url_has_oauth_credential(value))
            }
        };
        if has_credential {
            self.scan.has_credential = true;
            return Err(E::custom("credential"));
        }
        match self.place {
            Place::Model | Place::ModelsEntry | Place::ToolModel => {
                let name = model_name(value)?;
                match self.place {
                    Place::Model => self.scan.found.model = name,
                    Place::ModelsEntry => self.scan.found.models.extend(name),
                    Place::ToolModel => self.scan.found.tool_models.extend(name),
                    _ => unreachable!(),
                }
                Ok(())
            }
            _ => self.check_type(),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        let depth = self.check_depth()?;
        let place = match self.place {
            Place::Models => Place::ModelsEntry,
            Place::Tools => Place::ToolsEntry,
            Place::Credential => Place::Credential,
            Place::Other | Place::ToolsEntry | Place::ToolModel => Place::Other,
            Place::Root | Place::Model | Place::ModelsEntry => return self.check_type(),
        };
        let mut count = 0;
        while items
            .next_element_seed(Element {
                scan: &mut *self.scan,
                place,
                depth,
            })?
            .is_some()
        {
            count += 1;
            if place == Place::ModelsEntry && count > MAX_MODELS {
                return Err(A::Error::custom(format!(
                    "\"models\" has more than {MAX_MODELS} entries"
                )));
            }
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        let depth = self.check_depth()?;
        let is_root = self.place == Place::Root;
        let is_tool_entry = self.place == Place::ToolsEntry;
        if !is_root {
            self.check_type()?;
        }
        let mut has_tool_model = false;
        while let Some(place) = fields.next_key_seed(Key {
            scan: &mut *self.scan,
            is_root,
            is_tool_entry,
            has_tool_model: &mut has_tool_model,
        })? {
            fields.next_value_seed(Element {
                scan: &mut *self.scan,
                place,
                depth,
            })?;
        }
        Ok(())
    }
}

/// Reads a key and tells the place of its value.
struct Key<'a> {
    scan: &'a mut Scan,
    is_root: bool,
    is_tool_entry: bool,
    has_tool_model: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for Key<'_> {
    type Value = Place;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Place, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Key<'_> {
    type Value = Place;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E: Error>(self, key: &str) -> Result<Place, E> {
        if is_oauth_token_value(key) {
            self.scan.has_credential = true;
            return Err(E::custom("credential"));
        }
        // An upstream can ignore the case of a key, and the last of two equal keys can win there. So a
        // second `Model` could hide a model from the checks.
        let (place, is_second) = if self.is_root && folded(key).eq("model".chars()) {
            (
                Place::Model,
                std::mem::replace(&mut self.scan.has_model, true),
            )
        } else if self.is_root && folded(key).eq("models".chars()) {
            (
                Place::Models,
                std::mem::replace(&mut self.scan.has_models, true),
            )
        } else if self.is_root && folded(key).eq("tools".chars()) {
            (
                Place::Tools,
                std::mem::replace(&mut self.scan.has_tools, true),
            )
        } else if self.is_tool_entry && folded(key).eq("model".chars()) {
            (
                Place::ToolModel,
                std::mem::replace(self.has_tool_model, true),
            )
        } else if is_credential_key(key) {
            (Place::Credential, false)
        } else {
            (Place::Other, false)
        };
        if is_second {
            return Err(E::custom(format!("duplicate key {key:?}")));
        }
        Ok(place)
    }
}

fn is_url_string(value: &str) -> bool {
    let trimmed = value.trim_start();
    ["http://", "https://", "ws://", "wss://"]
        .iter()
        .any(|scheme| {
            trimmed
                .get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        })
}

/// Whether the URL at the start of a text has an OAuth or `aisg_` token as its login or as a parameter.
/// The text after the URL can be a prompt that only mentions a token.
fn url_has_oauth_credential(text: &str) -> bool {
    let url = text.split_whitespace().next().unwrap_or_default();
    if contains_oauth_credential(url_login(url)) {
        return true;
    }
    // A text that is still encoded after the decode limit can hide a token.
    let Some(url) = percent_decode_fully(url) else {
        return true;
    };
    let Some((_, parameters)) = url.split_once(['?', '#']) else {
        return false;
    };
    // The value of a parameter can be a URL with parameters. This split finds those too.
    parameters.split(['?', '&', '#', ';']).any(|parameter| {
        let (name, value) = parameter.split_once('=').unwrap_or(("", parameter));
        let value = value.replace('+', " ");
        is_oauth_token_value(name)
            || is_oauth_token_value(&value)
            || (is_url_string(&value) && contains_oauth_credential(url_login(&value)))
            || (is_credential_key(name) && !is_jwt(&value) && contains_oauth_credential(&value))
    })
}

/// The user name and password of a URL, or an empty text.
fn url_login(url: &str) -> &str {
    let (_, rest) = url.split_once("://").unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit_once('@').map_or("", |(login, _)| login)
}

/// Whether a value has the form of a signed token. Storage services sign the links to their files with
/// one, and such a link is not a login.
fn is_jwt(value: &str) -> bool {
    value.starts_with("ey")
        && value.split('.').count() == 3
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_=".contains(&byte))
}

/// Folds case like the JSON decoder of Go, which also accepts `ſ` for `s` and the Kelvin sign for `k`.
fn folded(key: &str) -> impl Iterator<Item = char> + '_ {
    key.chars().map(|c| match c {
        'ſ' => 's',
        '\u{212A}' => 'k',
        _ => c.to_ascii_lowercase(),
    })
}

pub(crate) fn is_credential_key(key: &str) -> bool {
    if key.len() > MAX_CREDENTIAL_KEY_BYTES {
        return false;
    }
    let name: String = folded(key)
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    CREDENTIAL_KEYS.contains(&name.as_str())
}

fn model_name<E: Error>(raw: &str) -> Result<Option<String>, E> {
    let name = raw.trim();
    if name.len() > MAX_MODEL_NAME_BYTES {
        return Err(E::custom(format!(
            "a model name is longer than {MAX_MODEL_NAME_BYTES} bytes"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(E::custom("a model name has control characters"));
    }
    Ok((!name.is_empty()).then(|| name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(body: &str) -> Result<RequestBodyInspection, ProxyError> {
        inspect_request_body_json(body.as_bytes())
    }

    #[test]
    fn finds_the_model_keys_in_any_case_and_refuses_a_second_one() {
        for body in [
            r#"{"model":"a","models":["b","c"]}"#,
            r#"{"MODEL":" a ","Models":["b","c"],"x":{"model":7,"models":1}}"#,
            r#"{"model":"a","modelſ":["b","c"]}"#,
        ] {
            let found = inspect(body).unwrap();
            assert_eq!(found.model.as_deref(), Some("a"), "{body}");
            assert_eq!(found.models, ["b", "c"], "{body}");
        }
        for body in [
            r#"{"model":"llama3","Model":"kimi-k2"}"#,
            r#"{"models":["a"],"MODELS":["kimi-k2"]}"#,
            r#"{"model":["kimi-k2"]}"#,
            r#"{"models":"kimi-k2"}"#,
            r#"{"models":[{"id":"kimi-k2"}]}"#,
            r#"{"model":"a\nb"}"#,
            r#"["model"]"#,
            r#"{"model":"a"} {}"#,
            r#"{"x":"\ud800"}"#,
        ] {
            let error = inspect(body).unwrap_err();
            assert!(matches!(error, ProxyError::InvalidRequest(_)), "{body}");
        }
    }

    #[test]
    fn limits_the_models_the_name_length_and_the_depth() {
        let models = |count: usize| format!(r#"{{"models":[{}"m"]}}"#, r#""m","#.repeat(count - 1));
        assert_eq!(inspect(&models(64)).unwrap().models.len(), 64);
        assert!(inspect(&models(65)).is_err());
        let named = |len: usize| format!(r#"{{"model":"{}"}}"#, "m".repeat(len));
        assert!(inspect(&named(2048)).is_ok());
        assert!(inspect(&named(2049)).is_err());
        let nested = |depth: usize| {
            format!(
                r#"{{"x":{}{}}}"#,
                "[".repeat(depth - 1),
                "]".repeat(depth - 1)
            )
        };
        assert!(inspect(&nested(64)).is_ok());
        assert!(inspect(&nested(65)).is_err());
    }

    #[test]
    fn refuses_oauth_credentials_anywhere_in_the_body() {
        // {"alg":"none"} . {"scope":"openid"} . x
        let jwt = "eyJhbGciOiJub25lIn0.eyJzY29wZSI6Im9wZW5pZCJ9.x";
        // {"alg":"none"} . {"sub":"1"} . x
        let plain_jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.x";
        for body in [
            r#"{"model":"x","api_key":"aisg_example"}"#.to_string(),
            r#"{"metadata":[{"note":"aisg_example"}]}"#.to_string(),
            r#"{"extra":{"X-Api-Key":["sk-ant-oat01-abc"]}}"#.to_string(),
            r#"{"headers":{"Authorization":"Bearer ya29.abc"}}"#.to_string(),
            r#"{"cookie":"a=1; session=aisg%255Fabc"}"#.to_string(),
            r#"{"password":"key is sk-ant-ort01-abc"}"#.to_string(),
            r#"{"x":"gho_abcdefghijklmnopqrstuvwxyz"}"#.to_string(),
            r#"{"aisg_example":1}"#.to_string(),
            format!(r#"{{"x":"{jwt}"}}"#),
            format!(r#"{{"token":"{plain_jwt}"}}"#),
            format!(r#"{{"token":"{}"}}"#, "a".repeat(MAX_CREDENTIAL_BYTES + 1)),
            format!(
                r#"{{"token":[{}"a"]}}"#,
                r#""abcd","#.repeat(MAX_CREDENTIAL_BYTES / 4)
            ),
        ] {
            let error = inspect(&body).unwrap_err();
            assert!(
                matches!(error, ProxyError::Guard(_)),
                "{:.80}: {error}",
                body
            );
        }
    }

    #[test]
    fn accepts_text_and_schemas_that_only_mention_tokens() {
        for body in [
            r#"{"messages":[{"content":"What does the prefix aisg_ or sk-ant-oat01-abc mean?"}]}"#,
            r#"{"messages":[{"content":"Set AISG_TOKEN and compute 1//2, then ya29. is odd"}]}"#,
            r#"{"tools":[{"name":"oauth_login","parameters":{"properties":{"token":{"type":"string","description":"an oauth_token"}}}}]}"#,
            r#"{"api_key":"sk-proj-abcdef","token":"Hello","password":null,"auth":{"kind":"none"}}"#,
        ] {
            assert!(inspect(body).is_ok(), "{body}");
        }
    }

    #[test]
    fn the_size_bound_counts_keys_and_values_outside_strings() {
        assert_eq!(json_size_bound(br#"{"a,b":[1,2,"\",["]}"#), 6);
        assert_eq!(json_size_bound(b"1"), 1);
    }

    #[test]
    fn collects_direct_tool_models_and_ignores_nested_schema_models() {
        let anthropic = r#"{
            "model":"claude-sonnet-4-6",
            "tools":[
                {"type":"advisor_20260301","name":"advisor","model":"claude-opus-4-6"},
                {"name":"lookup","input_schema":{"type":"object","properties":{"model":{"type":"string","default":"kimi-k2"}}}}
            ]
        }"#;
        let found = inspect(anthropic).unwrap();
        assert_eq!(found.model.as_deref(), Some("claude-sonnet-4-6"));
        assert_eq!(found.tool_models, ["claude-opus-4-6"]);

        let responses = r#"{
            "model":"gpt-5.2",
            "tools":[
                {"type":"image_generation","model":"gpt-image-1"},
                {"type":"function","parameters":{"properties":{"model":{"type":"string"}}}}
            ]
        }"#;
        let found = inspect(responses).unwrap();
        assert_eq!(found.tool_models, ["gpt-image-1"]);

        assert!(inspect(r#"{"tools":[{"type":"advisor","model":"a","Model":"b"}]}"#).is_err());
    }

    #[test]
    fn refuses_oauth_credentials_inside_urls() {
        for body in [
            r#"{"mcp_servers":[{"url":"https://example.com/mcp?access_token=ya29.abc123"}]}"#,
            r#"{"mcp_servers":[{"url":"http://example.com/mcp?token=aisg_example"}]}"#,
            r#"{"endpoint":"wss://example.com/ws?auth=sk-ant-oat01-abc"}"#,
            r#"{"endpoint":"WS://example.com/ws?k=gho_abcdefghijklmnopqrstuvwxyz"}"#,
            r#"{"url":"https://ya29.abc123@example.com/mcp"}"#,
            r#"{"url":"https://user:aisg%5Fexample@example.com/mcp"}"#,
            r#"{"url":"https://example.com/cb#access_token=ya29.abc123"}"#,
            r#"{"url":"https://example.com/mcp?auth=Bearer+ya29.abc123 is my server"}"#,
            r#"{"url":"https://example.com/mcp?x=Bearer%20aisg%255Fexample"}"#,
            r#"{"url":"https://example.com/go?to=https%3A%2F%2Fe.com%2Fmcp%3Ftoken%3Dya29.abc123"}"#,
            r#"{"url":"https://example.com/go?to=https%3A%2F%2Faisg_example%40e.com%2Fmcp"}"#,
            r#"{"url":"https://example.com/mcp?token=key:ya29.abc123"}"#,
            // {"alg":"none"} . {"scope":"openid"} . x
            r#"{"url":"https://example.com/a?token=eyJhbGciOiJub25lIn0.eyJzY29wZSI6Im9wZW5pZCJ9.x"}"#,
        ] {
            let error = inspect(body).unwrap_err();
            assert!(matches!(error, ProxyError::Guard(_)), "{body}: {error}");
        }
    }

    #[test]
    fn accepts_signed_links_and_text_after_a_url() {
        for text in [
            // {"alg":"HS256"} . {"url":"a/b.png","iat":1} . abc
            "https://p.supabase.co/storage/v1/object/sign/a/b.png?token=eyJhbGciOiJIUzI1NiJ9.eyJ1cmwiOiJhL2IucG5nIiwiaWF0IjoxfQ.abc",
            // {"alg":"HS256"} . {"url":"aisg_logo.png"} . abc
            "https://p.supabase.co/sign/b.png?token=eyJhbGciOiJIUzI1NiJ9.eyJ1cmwiOiJhaXNnX2xvZ28ucG5nIn0.abc&download=1",
            "https://docs.example.com/x explains the aisg_ prefix",
            "https://docs.example.com/x?page=2\nWhat do aisg_example and ya29.abc123 mean?",
            "https://example.com/search?q=aisg_+prefix",
            "https://b.s3.amazonaws.com/a.png?X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=0a1b",
            "https://github.com/org/repo/blob/main/aisg_client.py#L10",
        ] {
            let body = serde_json::json!({
                "messages": [{ "content": [{ "image_url": { "url": text } }] }]
            });
            assert!(inspect(&body.to_string()).is_ok(), "{text}");
        }
    }
}
