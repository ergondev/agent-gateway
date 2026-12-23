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
pub struct GrokCliAdapterOptions {
    pub common: CliAdapterCommonOptions,
    pub clock: Clock,
}

impl Default for GrokCliAdapterOptions {
    fn default() -> Self {
        Self {
            common: CliAdapterCommonOptions::with_binary("grok"),
            clock: system_clock(),
        }
    }
}

/// Unmodified official `grok` CLI adapter using `tokio::process::Command` with argv array only.
pub struct GrokCliAdapter {
    options: GrokCliAdapterOptions,
}

impl GrokCliAdapter {
    pub fn new(options: GrokCliAdapterOptions) -> Self {
        Self { options }
    }

    pub fn build_args(&self, request: &InferenceRequest) -> Result<Vec<String>, GatewayClientError> {
        let model = validate_cli_model_name(request.provider, &request.model)?;
        let mut args = self.options.common.extra_args.clone();
        args.push("--model".to_string());
        args.push(model);
        args.push("--stream".to_string());
        args.push("--output-format".to_string());
        args.push("jsonl".to_string());
        if let Some(effort) = request.reasoning_effort {
            args.push("--reasoning-effort".to_string());
            args.push(effort.as_str().to_string());
        }
        if let Some(max_tokens) = request.max_tokens {
            args.push("--max-tokens".to_string());
            args.push(max_tokens.to_string());
        }
        Ok(args)
    }
}

impl Default for GrokCliAdapter {
    fn default() -> Self {
        Self::new(GrokCliAdapterOptions::default())
    }
}

impl GatewayAdapter for GrokCliAdapter {
    fn name(&self) -> &str {
        "grok-cli"
    }

    fn supported_providers(&self) -> &[ProviderId] {
        &[ProviderId::Grok]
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
