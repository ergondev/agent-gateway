use std::path::Path;

use serde_json::Value;

use super::{check_no_tools, count, home_dir, status_field, strings, text, CliEvent, OfficialCli};
use crate::runner::event::{FinishReason, TurnError};
use crate::store::SessionUsage;

/// Every tool that Grok offers in a headless run. An empty `--tools` list does not remove them.
const TOOLS: &str = "ask_user_question,enter_plan_mode,exit_plan_mode,\
get_command_or_subagent_output,grep,image_edit,image_gen,image_to_video,kill_command_or_subagent,\
list_dir,monitor,read_file,reference_to_video,run_terminal_command,scheduler_create,\
scheduler_delete,scheduler_list,search_replace,search_tool,send_feedback,spawn_subagent,\
todo_write,use_tool,workflow,write";

/// Grok CLI. Checked against version 1.0.112.
#[derive(Default)]
pub(super) struct Grok {
    tools_checked: bool,
    spent: SessionUsage,
}

impl OfficialCli for Grok {
    fn login_file(&self) -> &'static str {
        ".grok/auth.json"
    }

    fn env(&self, home: &Path) -> Vec<(&'static str, String)> {
        vec![
            ("GROK_HOME", home_dir(home, ".grok")),
            ("GROK_DISABLE_AUTOUPDATER", "1".to_string()),
            ("GROK_TELEMETRY_ENABLED", "0".to_string()),
        ]
    }

    fn args(&self, model: &str) -> Vec<String> {
        strings(&[
            "-p",
            "--output-format",
            "streaming-json",
            "--verbatim",
            "--disallowed-tools",
            TOOLS,
            "--deny",
            "*",
            "--permission-mode",
            "dontAsk",
            "--disable-web-search",
            "--no-memory",
            "--no-plan",
            "--no-subagents",
            "--model",
            model,
        ])
    }

    fn input(&self, prompt: &str) -> Vec<u8> {
        // Grok runs prompts that start with `/` (even after whitespace, BOM, zero-width chars, or
        // in upper case) as local commands such as `/compact`, despite `--verbatim`. A word joiner
        // keeps them plain text.
        let stripped = prompt.trim_start_matches(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '\u{feff}' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}'
                )
        });
        if stripped.starts_with('/') {
            format!("\u{2060}{prompt}").into_bytes()
        } else {
            prompt.as_bytes().to_vec()
        }
    }

    fn read(&mut self, line: &Value) -> Option<CliEvent> {
        match line["type"].as_str()? {
            "available_commands" => match check_no_tools(&line["tools"]) {
                Ok(()) => {
                    self.tools_checked = true;
                    None
                }
                Err(reason) => Some(CliEvent::Breach(reason)),
            },
            "tool_call" | "tool_call_update" => {
                let name = line["toolName"].as_str().unwrap_or("unknown");
                Some(CliEvent::Breach(format!(
                    "the model called the tool {name}"
                )))
            }
            "text" | "thought" if !self.tools_checked => {
                check_no_tools(&Value::Null).err().map(CliEvent::Breach)
            }
            "text" => text(&line["data"]).map(CliEvent::Text),
            "thought" => text(&line["data"]).map(CliEvent::Thinking),
            "end" => Some(CliEvent::End(usage(&line["usage"]), outcome(line))),
            "error" => {
                let message =
                    text(&line["message"]).unwrap_or_else(|| "Grok reported an error".to_string());
                let status =
                    status_field(&line["http_status"]).or_else(|| status_in_payload(&message));
                let error = TurnError::upstream(message, status);
                Some(CliEvent::End(usage(&line["usage"]), Err(error)))
            }
            _ => None,
        }
    }

    fn usage_so_far(&mut self, line: &Value) -> Option<SessionUsage> {
        // Grok writes one such line for each response of the model.
        if line["type"] != "usage" {
            return None;
        }
        self.spent = self
            .spent
            .combine(usage(&line["usage"]), u64::saturating_add);
        Some(self.spent)
    }
}

/// Grok appends the error of its backend as one JSON object. A prompt inside that object is only a
/// string of it, and a prompt anywhere else breaks this form.
fn status_in_payload(message: &str) -> Option<u16> {
    let payload = message.strip_prefix("Internal error: ").unwrap_or(message);
    let payload: Value = serde_json::from_str(payload).ok()?;
    status_field(&payload["http_status"])
}

/// Grok documents that an unknown stop reason is not a success.
fn outcome(end: &Value) -> Result<FinishReason, TurnError> {
    match end["stopReason"].as_str() {
        Some("end_turn") => Ok(FinishReason::Stop),
        Some("max_tokens") => Ok(FinishReason::Length),
        Some("refusal") => Ok(FinishReason::ContentFilter),
        other => {
            let reason = other.unwrap_or("no reason");
            let message = format!("Grok ended the turn with {reason}");
            Err(TurnError::upstream(message, None))
        }
    }
}

fn usage(usage: &Value) -> SessionUsage {
    let cache_read_tokens = count(usage, "cache_read_input_tokens");
    let cache_write_tokens = count(usage, "cache_creation_input_tokens");
    SessionUsage {
        // Grok reports only the uncached part here.
        input_tokens: count(usage, "input_tokens")
            .saturating_add(cache_read_tokens)
            .saturating_add(cache_write_tokens),
        output_tokens: count(usage, "output_tokens"),
        reasoning_tokens: count(usage, "reasoning_tokens"),
        cache_read_tokens,
        cache_write_tokens,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::runner::event::TurnErrorCode;

    #[test]
    fn reads_a_captured_turn() {
        let mut cli = Grok::default();
        assert_eq!(
            cli.read(&json!({"type": "available_commands", "tools": [], "commands": ["compact"]})),
            None
        );
        assert_eq!(
            cli.read(&json!({"type": "thought", "data": "Thinking."})),
            Some(CliEvent::Thinking("Thinking.".to_string()))
        );
        assert_eq!(
            cli.read(&json!({"type": "text", "data": "One "})),
            Some(CliEvent::Text("One ".to_string()))
        );
        let counts = json!({"input_tokens": 7, "output_tokens": 4, "cache_read_input_tokens": 2,
            "cache_creation_input_tokens": 0, "reasoning_tokens": 1});
        let usage = SessionUsage {
            input_tokens: 9,
            output_tokens: 4,
            reasoning_tokens: 1,
            cache_read_tokens: 2,
            cache_write_tokens: 0,
        };
        let response = json!({"type": "usage", "usage": counts});
        assert_eq!(cli.read(&response), None);
        assert_eq!(cli.usage_so_far(&response), Some(usage));
        // `end` sums every response itself.
        let end = json!({"type": "end", "stopReason": "end_turn", "usage": counts});
        assert_eq!(
            cli.read(&end),
            Some(CliEvent::End(usage, Ok(FinishReason::Stop)))
        );
        assert_eq!(cli.usage_so_far(&end), None);

        let twice = cli.usage_so_far(&response).expect("a second response");
        assert_eq!((twice.input_tokens, twice.output_tokens), (18, 8));
    }

    #[test]
    fn stops_when_a_tool_is_offered_or_used() {
        for line in [
            json!({"type": "available_commands", "tools": ["read_file"]}),
            json!({"type": "available_commands"}),
            json!({"type": "tool_call", "toolName": "read_file"}),
            json!({"type": "text", "data": "before the tool list"}),
        ] {
            let event = Grok::default().read(&line);
            assert!(matches!(event, Some(CliEvent::Breach(_))), "{line}");
        }
    }

    #[test]
    fn an_unknown_stop_reason_is_a_failure() {
        let mut cli = Grok::default();
        for reason in ["cancelled", "hook_blocked", "something_new"] {
            let line = json!({"type": "end", "stopReason": reason});
            assert!(matches!(cli.read(&line), Some(CliEvent::End(_, Err(_)))));
        }
        for line in [
            json!({"type": "error", "message": "{\n  \"http_status\": 401\n}"}),
            json!({"type": "error", "message":
                "Internal error: {\n  \"message\": \"Unauthorized\",\n  \"http_status\": 401\n}"}),
            json!({"type": "error", "message": "explain status 429", "http_status": 401}),
        ] {
            let Some(CliEvent::End(_, Err(error))) = cli.read(&line) else {
                panic!("the turn failed");
            };
            assert_eq!(error.code, TurnErrorCode::AuthFailed, "{line}");
        }
    }

    #[test]
    fn slash_prompts_get_a_word_joiner() {
        let cli = Grok::default();
        for prompt in [
            "/compact",
            "  /compact",
            "\n/COMPACT",
            "\u{00a0}/compact",
            "\u{feff}/compact",
            "\u{200b}/compact",
            "\u{200c}/compact",
            "\u{200d}/compact",
            "\u{2060}/compact",
            " \u{feff}\u{200b}/compact",
        ] {
            let expected = format!("\u{2060}{prompt}");
            assert_eq!(cli.input(prompt), expected.as_bytes(), "{prompt:?}");
        }
        assert_eq!(cli.input("a/b"), b"a/b");
        assert_eq!(cli.input("hello"), b"hello");
    }

    #[test]
    fn huge_token_counts_saturate() {
        let counts = json!({
            "input_tokens": u64::MAX,
            "cache_read_input_tokens": 1,
            "cache_creation_input_tokens": 2,
            "output_tokens": 3
        });
        assert_eq!(usage(&counts).input_tokens, u64::MAX);
    }
}
