use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use serde_json::Value;

use super::{check_no_tools, count, home_dir, status_field, strings, text, CliEvent, OfficialCli};
use crate::runner::event::{FinishReason, TurnError};
use crate::store::SessionUsage;

/// Claude Code. Checked against version 2.1.354.
#[derive(Default)]
pub(super) struct Claude {
    tools_checked: bool,
    limit_resets_at: Option<i64>,
    /// The status that the error kind of an answer stands for.
    failed_with: Option<u16>,
    /// Tokens of the responses before the current one.
    earlier: SessionUsage,
    response: SessionUsage,
}

impl OfficialCli for Claude {
    fn login_file(&self) -> &'static str {
        ".claude/.credentials.json"
    }

    fn env(&self, home: &Path) -> Vec<(&'static str, String)> {
        vec![
            ("CLAUDE_CONFIG_DIR", home_dir(home, ".claude")),
            // Without this switch an `@path` in the prompt sends that file to the model, even with
            // all tools off. The login file is such a file.
            ("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1".to_string()),
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1".to_string()),
        ]
    }

    fn args(&self, model: &str) -> Vec<String> {
        strings(&[
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--include-partial-messages",
            "--no-session-persistence",
            "--tools",
            "",
            "--strict-mcp-config",
            "--setting-sources",
            "",
            "--disable-slash-commands",
            "--permission-mode",
            "dontAsk",
            "--model",
            model,
        ])
    }

    fn input(&self, prompt: &str) -> Vec<u8> {
        // Claude Code answers some slash commands itself, even when they are disabled. A leading
        // line break makes such a prompt plain text.
        let line_break = if prompt.starts_with('/') { "\n" } else { "" };
        format!("{line_break}{prompt}").into_bytes()
    }

    fn read(&mut self, line: &Value) -> Option<CliEvent> {
        match line["type"].as_str()? {
            "system" if line["subtype"] == "init" => self.check_start(line).err(),
            "rate_limit_event" => {
                let info = &line["rate_limit_info"];
                if info["status"] == "rejected" {
                    self.limit_resets_at = info["resetsAt"].as_i64();
                }
                None
            }
            "assistant" => {
                self.failed_with = match line["error"].as_str() {
                    Some("authentication_failed") => Some(401),
                    Some("rate_limit") => Some(429),
                    _ => None,
                };
                None
            }
            "stream_event" => self.read_delta(&line["event"]),
            "result" => Some(CliEvent::End(usage(&line["usage"]), self.outcome(line))),
            _ => None,
        }
    }

    fn usage_so_far(&mut self, line: &Value) -> Option<SessionUsage> {
        let event = &line["event"];
        match event["type"].as_str()? {
            "message_start" => {
                self.earlier = self.earlier.combine(self.response, u64::saturating_add);
                self.response = usage(&event["message"]["usage"]);
            }
            // The counts of a response only grow, and this event can leave some of them out.
            "message_delta" => {
                self.response = self.response.combine(usage(&event["usage"]), u64::max);
            }
            _ => return None,
        }
        Some(self.earlier.combine(self.response, u64::saturating_add))
    }
}

impl Claude {
    fn check_start(&mut self, init: &Value) -> Result<(), CliEvent> {
        check_no_tools(&init["tools"])
            .and_then(|()| check_no_tools(&init["mcp_servers"]))
            .map_err(CliEvent::Breach)?;
        if init["apiKeySource"] != "none" {
            let message = "the CLI uses an API key instead of the leased login";
            return Err(CliEvent::Breach(message.to_string()));
        }
        self.tools_checked = true;
        Ok(())
    }

    fn read_delta(&self, event: &Value) -> Option<CliEvent> {
        if !self.tools_checked {
            return check_no_tools(&Value::Null).err().map(CliEvent::Breach);
        }
        if event["type"] == "content_block_start" {
            let kind = event["content_block"]["type"].as_str()?;
            return kind
                .contains("tool")
                .then(|| CliEvent::Breach(format!("the model started a {kind} block")));
        }
        let delta = &event["delta"];
        match delta["type"].as_str()? {
            "text_delta" => text(&delta["text"]).map(CliEvent::Text),
            "thinking_delta" => text(&delta["thinking"]).map(CliEvent::Thinking),
            _ => None,
        }
    }

    fn outcome(&self, result: &Value) -> Result<FinishReason, TurnError> {
        if result["is_error"] == false {
            if result["num_turns"] == 0 {
                let message = "Claude Code answered the prompt without the model";
                return Err(TurnError::upstream(message.to_string(), None));
            }
            return Ok(match result["stop_reason"].as_str() {
                Some("end_turn" | "stop_sequence") => FinishReason::Stop,
                Some("max_tokens") => FinishReason::Length,
                Some("refusal") => FinishReason::ContentFilter,
                _ => FinishReason::Unknown,
            });
        }
        let message = text(&result["result"])
            .or_else(|| text(&result["subtype"]))
            .unwrap_or_else(|| "Claude Code reported an error".to_string());
        let status = status_field(&result["api_error_status"]).or(self.failed_with);
        let retry_after = self
            .limit_resets_at
            .and_then(|at| u64::try_from(at - Utc::now().timestamp()).ok())
            .map(Duration::from_secs);
        Err(TurnError {
            retry_after,
            ..TurnError::upstream(message, status)
        })
    }
}

fn usage(usage: &Value) -> SessionUsage {
    let cache_read_tokens = count(usage, "cache_read_input_tokens");
    let cache_write_tokens = count(usage, "cache_creation_input_tokens");
    SessionUsage {
        // Claude reports only the uncached part here.
        input_tokens: count(usage, "input_tokens")
            .saturating_add(cache_read_tokens)
            .saturating_add(cache_write_tokens),
        output_tokens: count(usage, "output_tokens"),
        reasoning_tokens: count(&usage["output_tokens_details"], "thinking_tokens"),
        cache_read_tokens,
        cache_write_tokens,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::runner::event::TurnErrorCode;

    fn init(tools: Value, key_source: &str) -> Value {
        json!({"type": "system", "subtype": "init", "tools": tools, "mcp_servers": [],
               "apiKeySource": key_source})
    }

    fn delta(delta: Value) -> Value {
        json!({"type": "stream_event", "event": {"type": "content_block_delta", "delta": delta}})
    }

    #[test]
    fn reads_a_captured_turn() {
        let mut cli = Claude::default();
        assert_eq!(cli.read(&init(json!([]), "none")), None);
        assert_eq!(
            cli.read(&delta(
                json!({"type": "thinking_delta", "thinking": "Let me think."})
            )),
            Some(CliEvent::Thinking("Let me think.".to_string()))
        );
        assert_eq!(
            cli.read(&delta(json!({"type": "text_delta", "text": "Hello"}))),
            Some(CliEvent::Text("Hello".to_string()))
        );
        // The CLI repeats the whole text here, so it must not be sent twice.
        let repeat = json!({"type": "assistant", "message": {"content": [{"type": "text", "text": "Hello"}]}});
        assert_eq!(cli.read(&repeat), None);
        let result = json!({"type": "result", "is_error": false, "stop_reason": "end_turn",
            "usage": {"input_tokens": 9, "cache_creation_input_tokens": 1,
                      "cache_read_input_tokens": 2, "output_tokens": 7,
                      "output_tokens_details": {"thinking_tokens": 3}}});
        let usage = SessionUsage {
            input_tokens: 12,
            output_tokens: 7,
            reasoning_tokens: 3,
            cache_read_tokens: 2,
            cache_write_tokens: 1,
        };
        assert_eq!(
            cli.read(&result),
            Some(CliEvent::End(usage, Ok(FinishReason::Stop)))
        );
    }

    #[test]
    fn counts_the_tokens_of_every_response_while_the_turn_runs() {
        let mut cli = Claude::default();
        cli.read(&init(json!([]), "none"));
        let start = json!({"type": "stream_event", "event": {"type": "message_start",
            "message": {"usage": {"input_tokens": 9, "cache_creation_input_tokens": 1,
                                  "cache_read_input_tokens": 2, "output_tokens": 1}}}});
        let end = json!({"type": "stream_event", "event": {"type": "message_delta",
            "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 7}}});
        let mut spent = Vec::new();
        for line in [&start, &end, &start, &end] {
            assert_eq!(cli.read(line), None);
            let usage = cli.usage_so_far(line).expect("the line holds counts");
            spent.push((usage.input_tokens, usage.output_tokens));
        }
        assert_eq!(spent, [(12, 1), (12, 7), (24, 8), (24, 14)]);
        let text = delta(json!({"type": "text_delta", "text": "Hello"}));
        assert_eq!(cli.usage_so_far(&text), None);
    }

    #[test]
    fn stops_when_tools_or_an_api_key_are_active() {
        for start in [
            init(json!(["Bash"]), "none"),
            init(Value::Null, "none"),
            init(json!([]), "ANTHROPIC_API_KEY"),
        ] {
            let event = Claude::default().read(&start);
            assert!(matches!(event, Some(CliEvent::Breach(_))), "{start}");
        }
        let early = delta(json!({"type": "text_delta", "text": "x"}));
        let event = Claude::default().read(&early);
        assert!(matches!(event, Some(CliEvent::Breach(_))));
        let mut cli = Claude::default();
        cli.read(&init(json!([]), "none"));
        let tool = json!({"type": "stream_event", "event": {"type": "content_block_start",
            "content_block": {"type": "tool_use", "name": "Bash"}}});
        assert!(matches!(cli.read(&tool), Some(CliEvent::Breach(_))));
    }

    #[test]
    fn a_slash_command_reaches_the_model_or_fails() {
        assert_eq!(Claude::default().input("/cost"), b"\n/cost");
        assert_eq!(Claude::default().input("a/b"), b"a/b");
        let intercepted = json!({"type": "result", "is_error": false, "num_turns": 0,
            "result": "/cost isn't available in this environment."});
        let event = Claude::default().read(&intercepted);
        assert!(matches!(event, Some(CliEvent::End(_, Err(_)))));
    }

    #[test]
    fn reads_the_status_of_a_failure_from_its_fields() {
        let result = json!({"type": "result", "is_error": true, "result": "status 429"});
        for (kind, status) in [
            (json!("authentication_failed"), Some(401)),
            (json!("rate_limit"), Some(429)),
            (json!("invalid_request"), None),
            (Value::Null, None),
        ] {
            let mut cli = Claude::default();
            cli.read(&json!({"type": "assistant", "error": kind}));
            let Some(CliEvent::End(_, Err(error))) = cli.read(&result) else {
                panic!("the turn failed");
            };
            assert_eq!(error.status_code, status, "{kind}");
            // The field of the result counts more.
            let mut exact = result.clone();
            exact["api_error_status"] = json!(400);
            let Some(CliEvent::End(_, Err(error))) = cli.read(&exact) else {
                panic!("the turn failed");
            };
            assert_eq!(error.status_code, Some(400), "{kind}");
        }
    }

    #[test]
    fn reads_the_reset_time_of_a_rate_limit() {
        let mut cli = Claude::default();
        let resets_at = Utc::now().timestamp() + 3600;
        cli.read(&json!({"type": "rate_limit_event",
            "rate_limit_info": {"status": "rejected", "resetsAt": resets_at}}));
        let result = json!({"type": "result", "subtype": "success", "is_error": true,
            "api_error_status": 429, "result": "You've hit your 5-hour limit"});
        let Some(CliEvent::End(_, Err(error))) = cli.read(&result) else {
            panic!("the turn failed");
        };
        assert_eq!(error.code, TurnErrorCode::RateLimited);
        let wait = error.retry_after.expect("the vendor named a reset time");
        assert!((3590..=3600).contains(&wait.as_secs()));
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
