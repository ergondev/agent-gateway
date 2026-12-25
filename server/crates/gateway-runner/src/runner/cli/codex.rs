use std::path::Path;
use std::time::Duration;

use chrono::{NaiveDateTime, Utc};
use serde_json::Value;

use super::{count, home_dir, leading_status, strings, text, CliEvent, OfficialCli};
use crate::runner::event::{FinishReason, TurnError};
use crate::store::SessionUsage;

/// Features that give the model a tool or read files beside the prompt. Codex refuses to start
/// when it does not know a name, so a renamed feature cannot stay on unnoticed.
const DISABLED_FEATURES: &[&str] = &[
    "apps",
    "browser_use",
    "browser_use_external",
    "code_mode_host",
    "computer_use",
    "goals",
    "hooks",
    "image_generation",
    "in_app_browser",
    "memories",
    "multi_agent",
    "plugins",
    "remote_plugin",
    "shell_snapshot",
    "shell_tool",
    "skill_mcp_dependency_install",
    "sleep_tool",
    "tool_suggest",
    "unified_exec",
    "view_image",
];

/// Codex CLI. Checked against version 0.178.0.
#[derive(Default)]
pub(super) struct Codex {
    sent_message: bool,
}

impl OfficialCli for Codex {
    fn login_file(&self) -> &'static str {
        ".codex/auth.json"
    }

    fn env(&self, home: &Path) -> Vec<(&'static str, String)> {
        vec![("CODEX_HOME", home_dir(home, ".codex"))]
    }

    fn args(&self, model: &str) -> Vec<String> {
        let mut args = strings(&[
            "exec",
            "--json",
            "--skip-git-repo-check",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
            "--sandbox",
            "read-only",
            "-c",
            "approval_policy=\"never\"",
            "-c",
            "cli_auth_credentials_store=\"file\"",
            "-c",
            "web_search=\"disabled\"",
        ]);
        for feature in DISABLED_FEATURES {
            args.extend(strings(&["--disable", feature]));
        }
        args.extend(strings(&["--model", model, "-"]));
        args
    }

    fn read(&mut self, line: &Value) -> Option<CliEvent> {
        match line["type"].as_str()? {
            "item.started" | "item.updated" => check_item(&line["item"]),
            "item.completed" => {
                let item = &line["item"];
                match item["type"].as_str()? {
                    "agent_message" => self.message(&item["text"]),
                    "reasoning" => text(&item["text"]).map(CliEvent::Thinking),
                    _ => check_item(item),
                }
            }
            "turn.completed" => Some(CliEvent::End(usage(&line["usage"]), Ok(FinishReason::Stop))),
            "turn.failed" => {
                let message = text(&line["error"]["message"])
                    .unwrap_or_else(|| "Codex reported an error".to_string());
                let status = status_at_start(&message);
                let error = TurnError {
                    retry_after: status.and_then(|_| retry_after(&message)),
                    ..TurnError::upstream(message, status)
                };
                Some(CliEvent::End(SessionUsage::default(), Err(error)))
            }
            // A plain `error` line is a warning, such as "Reconnecting... 2/5".
            _ => None,
        }
    }
}

impl Codex {
    /// Codex sends whole messages. A blank line keeps two of them apart.
    fn message(&mut self, message: &Value) -> Option<CliEvent> {
        let message = text(message)?;
        let joined = if self.sent_message {
            format!("\n\n{message}")
        } else {
            message
        };
        self.sent_message = true;
        Some(CliEvent::Text(joined))
    }
}

/// Codex reports each tool call as an item, so any item that is not plain output ends the turn.
fn check_item(item: &Value) -> Option<CliEvent> {
    let kind = item["type"].as_str()?;
    let harmless = matches!(kind, "agent_message" | "error" | "reasoning" | "todo_list");
    (!harmless).then(|| CliEvent::Breach(format!("the model started a {kind} item")))
}

/// Codex puts the status only into the message. These starts are fixed texts of the CLI. A message of
/// the vendor, which can quote the prompt, follows later or stands alone.
fn status_at_start(message: &str) -> Option<u16> {
    const NUMBERED: &[&str] = &["exceeded retry limit, last status: ", "unexpected status "];
    const FIXED: &[(&str, u16)] = &[
        ("You\u{2019}ve hit your usage limit", 429),
        ("You've hit your usage limit", 429),
        ("Your access token could not be refreshed", 401),
    ];
    let numbered = NUMBERED
        .iter()
        .find_map(|start| message.strip_prefix(start));
    numbered.and_then(leading_status).or_else(|| {
        let fixed = FIXED.iter().find(|(start, _)| message.starts_with(start));
        fixed.map(|(_, status)| *status)
    })
}

fn retry_after(message: &str) -> Option<Duration> {
    let (_, rest) = message.split_once("ry again at ")?;
    let (time, _) = rest.split_once(" UTC")?;
    let time = NaiveDateTime::parse_from_str(time, "%Y-%m-%d %H:%M:%S").ok()?;
    (time.and_utc() - Utc::now()).to_std().ok()
}

fn usage(usage: &Value) -> SessionUsage {
    SessionUsage {
        input_tokens: count(usage, "input_tokens"),
        output_tokens: count(usage, "output_tokens"),
        reasoning_tokens: count(usage, "reasoning_output_tokens"),
        cache_read_tokens: count(usage, "cached_input_tokens"),
        cache_write_tokens: count(usage, "cache_write_input_tokens"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::runner::event::TurnErrorCode;

    fn completed(item: Value) -> Value {
        json!({"type": "item.completed", "item": item})
    }

    #[test]
    fn reads_a_captured_turn() {
        let mut cli = Codex::default();
        for quiet in [
            json!({"type": "thread.started", "thread_id": "t"}),
            json!({"type": "turn.started"}),
            json!({"type": "error", "message": "Reconnecting... 2/5"}),
            completed(json!({"type": "error", "message": "Falling back", "severity": "warning"})),
        ] {
            assert_eq!(cli.read(&quiet), None, "{quiet}");
        }
        let message = |text: &str| completed(json!({"type": "agent_message", "text": text}));
        assert_eq!(
            cli.read(&message("Hello world")),
            Some(CliEvent::Text("Hello world".to_string()))
        );
        assert_eq!(
            cli.read(&message("Again")),
            Some(CliEvent::Text("\n\nAgain".to_string()))
        );
        let end = json!({"type": "turn.completed", "usage": {"input_tokens": 12,
            "cached_input_tokens": 4, "cache_write_input_tokens": 0, "output_tokens": 6,
            "reasoning_output_tokens": 2}});
        let usage = SessionUsage {
            input_tokens: 12,
            output_tokens: 6,
            reasoning_tokens: 2,
            cache_read_tokens: 4,
            cache_write_tokens: 0,
        };
        assert_eq!(
            cli.read(&end),
            Some(CliEvent::End(usage, Ok(FinishReason::Stop)))
        );
    }

    #[test]
    fn stops_at_the_start_of_any_tool_item() {
        for kind in [
            "command_execution",
            "file_change",
            "mcp_tool_call",
            "new_kind",
        ] {
            let line = json!({"type": "item.started", "item": {"type": kind}});
            let event = Codex::default().read(&line);
            assert!(matches!(event, Some(CliEvent::Breach(_))), "{kind}");
        }
    }

    #[test]
    fn reads_the_status_at_the_start_of_a_message() {
        for (message, status) in [
            (
                "exceeded retry limit, last status: 429 Too Many Requests",
                Some(429),
            ),
            (
                "unexpected status 401 Unauthorized: explain status 429",
                Some(401),
            ),
            (
                "unexpected status 400 Bad Request: explain status 401",
                Some(400),
            ),
            (
                "You\u{2019}ve hit your usage limit. Upgrade to Pro",
                Some(429),
            ),
            (
                "Your access token could not be refreshed because you have since logged out or \
                 signed in to another account. Please sign in again.",
                Some(401),
            ),
            ("{\"detail\": \"unexpected status 401\"}", None),
            ("unexpected status of the job: 401", None),
        ] {
            assert_eq!(status_at_start(message), status, "{message}");
        }
    }

    #[test]
    fn reads_the_retry_time_of_a_rate_limit() {
        let at = (Utc::now() + chrono::Duration::hours(1)).format("%Y-%m-%d %H:%M:%S");
        let line = json!({"type": "turn.failed", "error": {"message": format!(
            "exceeded retry limit, last status: 429 Too Many Requests. Try again at {at} UTC.")}});
        let Some(CliEvent::End(_, Err(error))) = Codex::default().read(&line) else {
            panic!("the turn failed");
        };
        assert_eq!(error.code, TurnErrorCode::RateLimited);
        let wait = error.retry_after.expect("the message names a time");
        assert!((3590..=3600).contains(&wait.as_secs()));
    }
}
