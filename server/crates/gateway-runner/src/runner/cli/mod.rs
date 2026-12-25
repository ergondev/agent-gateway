//! The four official CLIs: how to start each one, and how to read its output.
//!
//! Every CLI runs with its tools off, because a tool could read the login file. An adapter also
//! checks what its CLI reports. A CLI version that ignores a flag therefore ends the turn.
//!
//! A status rests an account, so it comes only from a field that the CLI fills itself, or from the
//! fixed start of a message. The rest of an error text can quote the prompt. A caller could otherwise
//! rest every account of a pool with a prompt such as "explain status 401". A failure without such a
//! status rests no account.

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

    /// The HTTP status of a failed turn, for a CLI that names it only on stderr. Stderr can quote the
    /// prompt too. `reported` is false when the CLI ended without a result.
    fn status_from_stderr(&self, _stderr: &str, _reported: bool) -> Option<u16> {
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

/// Reads a status from a structured field.
fn status_field(value: &Value) -> Option<u16> {
    let status = value.as_u64().and_then(|status| u16::try_from(status).ok());
    status.filter(|status| (400..600).contains(status))
}

/// Reads the three digits at the start of `text`.
fn leading_status(text: &str) -> Option<u16> {
    let (digits, rest) = text.split_at_checked(3)?;
    let ends_here = !rest.starts_with(|next: char| next.is_ascii_alphanumeric());
    let status = digits.parse().ok().filter(|_| ends_here)?;
    (400..600).contains(&status).then_some(status)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Error texts that quote a prompt. A caller chooses these words, so they say nothing about the
    /// account.
    const QUOTED_PROMPTS: &[&str] = &[
        "400 Bad Request: cannot process \"explain status 401\"",
        "invalid prompt: explain status: 429 Too Many Requests",
        "invalid prompt: exceeded retry limit, last status: 429 Too Many Requests",
        "invalid prompt: unexpected status 401 Unauthorized",
        "invalid prompt: RESOURCE_EXHAUSTED (code 429): busy",
        "invalid prompt: {\"http_status\": 401}",
        "invalid prompt:\nInternal error: {\"http_status\": 401}",
        "Internal error: {\"message\": \"\\\"http_status\\\": 401\"}",
        "Internal error: {\"message\": \"x\", \"data\": {\"http_status\": 401}}",
        "invalid prompt: you hit your usage limit, authentication required, not signed in, \
         failed to authenticate, please sign in again",
    ];

    /// The failure line of `engine` with `message` as its only free text.
    fn failure(engine: Engine, message: &str) -> Value {
        match engine {
            Engine::Agy => json!({"event": "result",
                "result": {"status": "ERROR", "error": message}}),
            Engine::Claude => json!({"type": "result", "is_error": true, "result": message}),
            Engine::Codex => json!({"type": "turn.failed", "error": {"message": message}}),
            Engine::Grok => json!({"type": "error", "message": message}),
        }
    }

    #[test]
    fn a_quoted_prompt_never_names_a_status() {
        for engine in Engine::ALL {
            for message in QUOTED_PROMPTS {
                let mut cli = official_cli(engine, None);
                let Some(CliEvent::End(_, Err(error))) = cli.read(&failure(engine, message)) else {
                    panic!("{engine}: the turn failed");
                };
                assert_eq!(error.status_code, None, "{engine}: {message}");
                assert_eq!(error.signal(), None, "{engine}: {message}");
                for reported in [true, false] {
                    let status = cli.status_from_stderr(message, reported);
                    assert_eq!(status, None, "{engine}: {message}");
                }
            }
        }
    }

    #[test]
    fn a_leading_status_is_a_whole_number() {
        for (text, status) in [
            ("429 Too Many Requests", Some(429)),
            ("401", Some(401)),
            ("4290", None),
            ("200 OK", None),
            ("é", None),
            ("4é", None),
            ("", None),
        ] {
            assert_eq!(leading_status(text), status, "{text}");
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
