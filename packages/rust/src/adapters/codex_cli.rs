use crate::cli_process::{
    stream_cli_process, validate_cli_model_name, CliAdapterCommonOptions, CliStreamConfig,
};
use crate::contract::{
    system_clock, AuthMode, Clock, GatewayAdapter, InferenceRequest, ProviderId,
};
use crate::errors::GatewayClientError;
use crate::events::EventStream;
use crate::messages::{build_single_prompt, validate_inference_request};

#[derive(Clone)]
pub struct CodexCliAdapterOptions {
    pub common: CliAdapterCommonOptions,
    pub clock: Clock,
}

impl Default for CodexCliAdapterOptions {
    fn default() -> Self {
        Self {
            common: CliAdapterCommonOptions::with_binary("codex"),
            clock: system_clock(),
        }
    }
}

/// Unmodified official `codex` CLI adapter using `tokio::process::Command` with argv array only.
pub struct CodexCliAdapter {
    options: CodexCliAdapterOptions,
}

impl CodexCliAdapter {
    pub fn new(options: CodexCliAdapterOptions) -> Self {
        Self { options }
    }

    pub fn build_args(&self, request: &InferenceRequest) -> Result<Vec<String>, GatewayClientError> {
        let model = validate_cli_model_name(request.provider, &request.model)?;
        let mut args = self.options.common.extra_args.clone();
        args.push("exec".to_string());
        args.push("--json".to_string());
        args.push("--model".to_string());
        args.push(model);
        if let Some(effort) = request.reasoning_effort {
            args.push("--config".to_string());
            args.push(format!("model_reasoning_effort={}", effort.as_str()));
        }
        args.push("-".to_string());
        Ok(args)
    }
}

impl Default for CodexCliAdapter {
    fn default() -> Self {
        Self::new(CodexCliAdapterOptions::default())
    }
}

impl GatewayAdapter for CodexCliAdapter {
    fn name(&self) -> &str {
        "codex-cli"
    }

    fn supported_providers(&self) -> &[ProviderId] {
        &[ProviderId::Codex]
    }

    fn supported_auth_modes(&self) -> &[AuthMode] {
        &[AuthMode::Cli]
    }

    fn stream(&self, request: InferenceRequest) -> Result<EventStream, GatewayClientError> {
        validate_inference_request(&request)?;
        let argv = self.build_args(&request)?;
        let prompt = build_single_prompt(&request);
        let request_id = request.metadata.as_ref().and_then(|m| m.request_id.clone());

        Ok(stream_cli_process(CliStreamConfig {
            binary: self.options.common.binary.clone(),
            argv,
            stdin_text: Some(prompt),
            cwd: self.options.common.cwd.clone(),
            env: self.options.common.env.clone(),
            inherit_process_env: self.options.common.inherit_process_env,
            kill_grace_ms: self.options.common.kill_grace_ms,
            max_line_bytes: self.options.common.max_line_bytes,
            max_stderr_bytes: self.options.common.max_stderr_bytes,
            provider: request.provider,
            model: request.model,
            request_id,
            clock: self.options.clock.clone(),
            cancel: request.cancel,
            timeout_ms: request.timeout_ms,
        }))
    }
}
