//! The four official CLIs: how to start each one, and how to read its output.
//!
//! Every CLI runs with its tools off, because a tool could read the login file. An adapter also
//! checks what its CLI reports. A CLI version that ignores a flag therefore ends the turn.

mod agy;
mod claude;
mod codex;
mod grok;

use std::path::Path;

use serde_json::Value;

use super::event::{FinishReason, TurnError};
use crate::engine::Engine;
use crate::store::SessionUsage;

/// What one line of CLI output means for the turn.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CliEvent {
    Thinking(String),
    Text(String),
    /// The CLI can act outside the turn, or it did not prove that it cannot.
    Breach(String),
    End(SessionUsage, Result<FinishReason, TurnError>),
}

/// One official CLI during one turn.
pub(super) trait OfficialCli: Send {
    /// Path of the login file in the private home.
    fn login_file(&self) -> &'static str;

    /// Variables that only this CLI needs.
    fn env(&self, home: &Path) -> Vec<(&'static str, String)>;

    fn args(&self, model: &str) -> Vec<String>;

    /// The prompt goes through stdin, so it never shows in the process list.
    fn input(&self, prompt: &str) -> Vec<u8> {
        prompt.as_bytes().to_vec()
    }

    fn read(&mut self, line: &Value) -> Option<CliEvent>;

    /// All tokens of the turn so far, when this line changes them. A CLI that reports them only at
    /// the end uses [`CliEvent::End`] alone.
    fn usage_so_far(&mut self, _line: &Value) -> Option<SessionUsage> {
        None
    }

    /// The HTTP status of a failed turn, for a CLI that names it only on stderr.
    fn status_from_stderr(&self, _stderr: &str) -> Option<u16> {
        None
    }
}

/// `cloud_code_endpoint` only matters to Antigravity.
pub(super) fn official_cli(
    engine: Engine,
    cloud_code_endpoint: Option<&str>,
) -> Box<dyn OfficialCli> {
    match engine {
        Engine::Agy => Box::new(agy::Agy::new(cloud_code_endpoint)),
        Engine::Claude => Box::new(claude::Claude::default()),
        Engine::Codex => Box::new(codex::Codex::default()),
        Engine::Grok => Box::new(grok::Grok::default()),
    }
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_string()).collect()
}

fn home_dir(home: &Path, name: &str) -> String {
    home.join(name).to_string_lossy().into_owned()
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn count(usage: &Value, field: &str) -> u64 {
    usage[field].as_u64().unwrap_or_default()
}

/// Accepts only an empty tool list. A missing list proves nothing.
fn check_no_tools(tools: &Value) -> Result<(), String> {
    match tools.as_array() {
        Some(list) if list.is_empty() => Ok(()),
        Some(list) => Err(format!("the CLI offers {} tools to the model", list.len())),
        None => Err("the CLI did not report its tools".to_string()),
    }
}

/// Finds the HTTP status that an error text names, or the one that known wording stands for.
pub(super) fn status_in_text(text: &str) -> Option<u16> {
    let named = ["status ", "status: ", "http_status\": ", "(code "]
        .iter()
        .flat_map(|marker| text.split(marker).skip(1))
        .filter_map(|rest| rest.get(..3)?.parse().ok())
        .find(|status| (400..600).contains(status));
    named.or_else(|| {
        let text = text.to_ascii_lowercase();
        let says = |words: &[&str]| words.iter().any(|word| text.contains(word));
        if says(&[
            "authentication required",
            "failed to authenticate",
            "not signed in",
            "sign in again",
        ]) {
            Some(401)
        } else if says(&["usage limit"]) {
            Some(429)
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_status_in_real_error_texts() {
        for (text, status) in [
            (
                "exceeded retry limit, last status: 429 Too Many Requests. Try again at \
                 2026-12-25 02:12:03 UTC.",
                Some(429),
            ),
            (
                "Your access token could not be refreshed because you have since logged out or \
                 signed in to another account. Please sign in again.",
                Some(401),
            ),
            (
                "Failed to authenticate: OAuth session expired and could not be refreshed",
                Some(401),
            ),
            (
                "Internal error: {\n  \"message\": \"Unauthorized\",\n  \"http_status\": 401\n}",
                Some(401),
            ),
            (
                "Error: authentication required. Run 'agy' to log in, then retry.",
                Some(401),
            ),
            (
                "RESOURCE_EXHAUSTED (code 429): stub says RESOURCE_EXHAUSTED",
                Some(429),
            ),
            ("the last status 200 was fine", None),
            ("unknown model key: model not found", None),
            ("status é", None),
        ] {
            assert_eq!(status_in_text(text), status, "{text}");
        }
    }

    #[test]
    fn no_cli_gets_a_proxy_an_endpoint_or_a_key() {
        for engine in Engine::ALL {
            for (name, _) in official_cli(engine, None).env(Path::new("/home/x")) {
                for forbidden in ["PROXY", "URL", "GATEWAY", "API_KEY", "TOKEN"] {
                    assert!(!name.contains(forbidden), "{engine}: {name}");
                }
            }
        }
    }

    #[test]
    fn only_antigravity_gets_the_configured_endpoint() {
        for engine in Engine::ALL {
            let env = official_cli(engine, Some("https://gateway.example")).env(Path::new("/x"));
            let endpoints: Vec<_> = env
                .into_iter()
                .filter(|(_, value)| value.contains("gateway.example"))
                .collect();
            let expected = match engine {
                Engine::Agy => vec![("CLOUD_CODE_URL", "https://gateway.example".to_string())],
                _ => Vec::new(),
            };
            assert_eq!(endpoints, expected, "{engine}");
        }
    }

    #[test]
    fn the_prompt_is_never_an_argument() {
        for engine in Engine::ALL {
            let cli = official_cli(engine, None);
            let input = String::from_utf8(cli.input("the \"prompt\"")).expect("UTF-8 input");
            assert!(input.contains("prompt"), "{engine}");
            assert!(cli.args("model-x").contains(&"model-x".to_string()));
        }
    }
}
