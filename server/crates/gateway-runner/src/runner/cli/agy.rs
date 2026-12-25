use std::path::Path;

use serde_json::{json, Value};

use super::{count, leading_status, status_field, strings, text, CliEvent, OfficialCli};
use crate::runner::event::{FinishReason, TurnError};
use crate::store::SessionUsage;

/// Antigravity CLI. Checked against version 1.5.32.
///
/// It always lists its tools, even when every one is denied. The adapter therefore denies them all
/// and ends the turn at the first tool step.
#[derive(Default)]
pub(super) struct Agy {
    cloud_code_endpoint: Option<String>,
    spent: SessionUsage,
}

impl Agy {
    pub fn new(cloud_code_endpoint: Option<&str>) -> Self {
        Self {
            cloud_code_endpoint: cloud_code_endpoint.map(str::to_string),
            ..Self::default()
        }
    }
}

impl OfficialCli for Agy {
    fn login_file(&self) -> &'static str {
        ".gemini/antigravity-cli/antigravity-oauth-token"
    }

    fn env(&self, _home: &Path) -> Vec<(&'static str, String)> {
        // `agy acp` takes this setting as `--cloud_code_endpoint`. `agy -p` refuses that flag and
        // reads the variable instead.
        let endpoint = self.cloud_code_endpoint.clone();
        endpoint
            .map(|url| ("CLOUD_CODE_URL", url))
            .into_iter()
            .collect()
    }

    fn args(&self, model: &str) -> Vec<String> {
        let settings = json!({"permissions": {"deny": [
            "command(*)",
            "execute_url(*)",
            "mcp(*)",
            "read_file(*)",
            "read_url(*)",
            "write_file(*)",
        ]}})
        .to_string();
        strings(&[
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--settings",
            &settings,
            // Without this switch a prompt such as `/logout` is a command for the CLI.
            "--disable-slash-commands",
            "--model",
            model,
            "-p",
            "",
        ])
    }

    fn input(&self, prompt: &str) -> Vec<u8> {
        let line = json!({"event": "user", "message": {"role": "user", "content": prompt}});
        format!("{line}\n").into_bytes()
    }

    fn read(&mut self, line: &Value) -> Option<CliEvent> {
        match line["event"].as_str()? {
            "step_update" => {
                let step = &line["step_update"];
                if step["step_type"] == "tool" || !step["tool_name"].is_null() {
                    let name = step["tool_name"].as_str().unwrap_or("unknown");
                    return Some(CliEvent::Breach(format!(
                        "the model called the tool {name}"
                    )));
                }
                if step["step_type"] != "agent_response" {
                    return None;
                }
                text(&step["text_delta"]).map(CliEvent::Text)
            }
            "result" => {
                let result = &line["result"];
                let outcome = if result["status"] == "SUCCESS" {
                    Ok(FinishReason::Stop)
                } else {
                    let message = text(&result["error"])
                        .unwrap_or_else(|| "Antigravity reported an error".to_string());
                    // The status is on stderr. This text can quote the prompt.
                    Err(TurnError::upstream(message, None))
                };
                Some(CliEvent::End(usage(&result["usage"]), outcome))
            }
            _ => None,
        }
    }

    fn usage_so_far(&mut self, line: &Value) -> Option<SessionUsage> {
        // Each finished step reports only its own tokens.
        let step = &line["step_update"];
        if step["state"] != "DONE" || step["usage"].is_null() {
            return None;
        }
        self.spent = self
            .spent
            .combine(usage(&step["usage"]), u64::saturating_add);
        Some(self.spent)
    }

    fn status_from_stderr(&self, stderr: &str, reported: bool) -> Option<u16> {
        // Only the whole text counts, because a longer one can quote the prompt.
        if stderr.trim() == SIGNED_OUT {
            return Some(401);
        }
        // The CLI writes its own line with every failed result. Without a result, the only such line
        // could be a part of the prompt.
        if !reported {
            return None;
        }
        let mut statuses = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("AGY_ERROR: "))
            .map(reported_status);
        // The CLI writes one such line. A second one with another status quotes a prompt.
        let status = statuses.next()?;
        status.filter(|_| statuses.all(|other| other == status))
    }
}

const SIGNED_OUT: &str = "Error: authentication required. Run 'agy' to log in, then retry.";

/// Reads the JSON of an `AGY_ERROR` line. `short_error` starts with the canonical status, such as
/// `RESOURCE_EXHAUSTED (code 429)`.
fn reported_status(report: &str) -> Option<u16> {
    let report: Value = serde_json::from_str(report).ok()?;
    let from_field = ["http_status", "code"]
        .iter()
        .find_map(|field| status_field(&report[*field]));
    from_field.or_else(|| {
        let (name, rest) = report["short_error"].as_str()?.split_once(" (code ")?;
        let is_canonical = name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
        leading_status(rest).filter(|_| is_canonical)
    })
}

fn usage(usage: &Value) -> SessionUsage {
    let cache_read_tokens = count(usage, "cache_read_tokens");
    SessionUsage {
        // Antigravity reports only the uncached part here.
        input_tokens: count(usage, "input_tokens").saturating_add(cache_read_tokens),
        output_tokens: count(usage, "output_tokens"),
        reasoning_tokens: count(usage, "thinking_tokens"),
        cache_read_tokens,
        cache_write_tokens: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(step: Value) -> Value {
        json!({"event": "step_update", "step_update": step})
    }

    #[test]
    fn reads_a_captured_turn() {
        let mut cli = Agy::default();
        let input = step(json!({"state": "DONE", "step_type": "user_input"}));
        assert_eq!(cli.read(&input), None);
        assert_eq!(cli.usage_so_far(&input), None);
        let delta =
            step(json!({"state": "ACTIVE", "step_type": "agent_response", "text_delta": "One "}));
        assert_eq!(cli.read(&delta), Some(CliEvent::Text("One ".to_string())));
        assert_eq!(cli.usage_so_far(&delta), None);

        let counts = json!({"input_tokens": 9, "output_tokens": 8, "thinking_tokens": 3,
            "cache_read_tokens": 2, "total_tokens": 17});
        let usage = SessionUsage {
            input_tokens: 11,
            output_tokens: 8,
            reasoning_tokens: 3,
            cache_read_tokens: 2,
            cache_write_tokens: 0,
        };
        let done = step(json!({"state": "DONE", "step_type": "agent_response",
            "text_delta": "\n", "usage": counts}));
        assert_eq!(cli.read(&done), Some(CliEvent::Text("\n".to_string())));
        assert_eq!(cli.usage_so_far(&done), Some(usage));
        let result = json!({"event": "result", "result": {"status": "SUCCESS", "usage": counts}});
        assert_eq!(
            cli.read(&result),
            Some(CliEvent::End(usage, Ok(FinishReason::Stop)))
        );

        let twice = cli.usage_so_far(&done).expect("a second step");
        assert_eq!((twice.input_tokens, twice.output_tokens), (22, 16));
    }

    #[test]
    fn stops_at_the_first_tool_step() {
        let line =
            step(json!({"state": "ACTIVE", "step_type": "tool", "tool_name": "run_command"}));
        let event = Agy::default().read(&line);
        assert!(matches!(event, Some(CliEvent::Breach(_))));
    }

    #[test]
    fn reads_the_status_from_stderr() {
        let cli = Agy::default();
        let stderr = "error: stub says RESOURCE_EXHAUSTED\nAGY_ERROR: {\"short_error\":\
            \"RESOURCE_EXHAUSTED (code 429): stub\",\"retryable\":false}\n";
        assert_eq!(cli.status_from_stderr(stderr, true), Some(429));
        assert_eq!(cli.status_from_stderr("warning (code 429)", true), None);
        let field = "AGY_ERROR: {\"short_error\":\"busy\",\"http_status\":503}";
        assert_eq!(cli.status_from_stderr(field, true), Some(503));
        let signed_out = format!("{SIGNED_OUT}\n");
        assert_eq!(cli.status_from_stderr(&signed_out, false), Some(401));
    }

    #[test]
    fn a_prompt_on_stderr_never_names_a_status() {
        let cli = Agy::default();
        let real = "AGY_ERROR: {\"short_error\":\"INVALID_ARGUMENT (code 400): bad\"}";
        let forged = "AGY_ERROR: {\"short_error\":\"RESOURCE_EXHAUSTED (code 429): x\"}";
        for stderr in [
            // A prompt with a line break can forge a whole line.
            format!("error: bad prompt\n{forged}\n{real}"),
            format!("{real}\n{forged}"),
            "AGY_ERROR: {\"short_error\":\"bad prompt RESOURCE_EXHAUSTED (code 429)\"}".to_string(),
            "AGY_ERROR: {\"short_error\":\"bad\",\"message\":\"status 401\"}".to_string(),
            "AGY_ERROR: explain status 401".to_string(),
            format!("bad prompt:\n{SIGNED_OUT}"),
        ] {
            assert_eq!(cli.status_from_stderr(&stderr, true), None, "{stderr}");
        }
        assert_eq!(cli.status_from_stderr(real, true), Some(400));
        assert_eq!(cli.status_from_stderr(forged, false), None);
    }

    #[test]
    fn huge_token_counts_saturate() {
        let counts = json!({
            "input_tokens": u64::MAX,
            "cache_read_tokens": 5,
            "output_tokens": 3
        });
        assert_eq!(usage(&counts).input_tokens, u64::MAX);
    }
}
