package agentgateway

import (
	"context"
	"strconv"
	"strings"
)

// CommonCLIOptions holds shared configuration for unmodified official CLI adapters.
type CommonCLIOptions struct {
	Binary            string
	ExtraArgs         []string
	Cwd               string
	Env               map[string]string
	InheritProcessEnv bool
	KillGraceMs       int64
	MaxLineBytes      int
	MaxStderrBytes    int
	CommandFactory    CommandFactory
	Clock             ClockFn
}

func validateCLIModel(provider ProviderId, model string) (string, error) {
	trimmed := strings.TrimSpace(model)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"InferenceRequest.model must not start with '-' or contain control characters",
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	return trimmed, nil
}

func validateCLIReasoningEffort(provider ProviderId, model string, effort ReasoningEffort) (ReasoningEffort, error) {
	if effort == "" {
		return "", nil
	}
	switch effort {
	case ReasoningEffortNone,
		ReasoningEffortMinimal,
		ReasoningEffortLow,
		ReasoningEffortMedium,
		ReasoningEffortHigh,
		ReasoningEffortXHigh:
		return effort, nil
	default:
		return "", NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"InferenceRequest.reasoningEffort must be one of none, minimal, low, medium, high, xhigh",
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
}

func singleErrorStream(provider ProviderId, model string, clock ClockFn, err *GatewayClientError) <-chan StreamEvent {
	ch := make(chan StreamEvent, 1)
	events := NewEventFactory(provider, model, clock)
	ch <- events.Error(err)
	close(ch)
	return ch
}

// AgyCLIAdapterOptions configures AgyCLIAdapter.
type AgyCLIAdapterOptions = CommonCLIOptions

// AgyCLIAdapter wraps the unmodified official `agy` CLI with argv-only execution.
type AgyCLIAdapter struct {
	opts AgyCLIAdapterOptions
}

// NewAgyCLIAdapter creates an AgyCLIAdapter.
func NewAgyCLIAdapter(opts AgyCLIAdapterOptions) *AgyCLIAdapter {
	return &AgyCLIAdapter{opts: opts}
}

func (a *AgyCLIAdapter) Name() string                     { return "agy-cli" }
func (a *AgyCLIAdapter) SupportedProviders() []ProviderId { return []ProviderId{ProviderAgy} }
func (a *AgyCLIAdapter) SupportedAuthModes() []AuthMode   { return []AuthMode{AuthModeCLI} }

// BuildArgs constructs the argv slice for `agy`, rejecting leading-dash model names and invalid effort values.
func (a *AgyCLIAdapter) BuildArgs(req InferenceRequest) ([]string, error) {
	model, err := validateCLIModel(req.Provider, req.Model)
	if err != nil {
		return nil, err
	}
	effort, err := validateCLIReasoningEffort(req.Provider, req.Model, req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(a.opts.ExtraArgs)+8)
	args = append(args, a.opts.ExtraArgs...)
	args = append(args, "--model", model, "--output-format", "stream-json")
	if effort != "" {
		args = append(args, "--thought-level", string(effort))
	}
	if req.MaxTokens != nil {
		args = append(args, "--max-tokens", strconv.Itoa(*req.MaxTokens))
	}
	return args, nil
}

// Stream runs `agy` and yields normalised StreamEvents.
func (a *AgyCLIAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	if err := ValidateInferenceRequest(req); err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	argv, err := a.BuildArgs(req)
	if err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	binary := a.opts.Binary
	if binary == "" {
		binary = "agy"
	}
	var reqID string
	if req.Metadata != nil {
		reqID = req.Metadata.RequestID
	}
	reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
	rawCh := streamCLIProcess(reqCtx, CLIStreamOptions{
		Binary:            binary,
		Argv:              argv,
		StdinText:         BuildSinglePrompt(req),
		Cwd:               a.opts.Cwd,
		Env:               a.opts.Env,
		InheritProcessEnv: a.opts.InheritProcessEnv,
		KillGraceMs:       a.opts.KillGraceMs,
		MaxLineBytes:      a.opts.MaxLineBytes,
		MaxStderrBytes:    a.opts.MaxStderrBytes,
		CommandFactory:    a.opts.CommandFactory,
		Provider:          req.Provider,
		Model:             req.Model,
		AuthMode:          AuthModeCLI,
		RequestID:         reqID,
		Clock:             a.opts.Clock,
	})
	return cancelOnClose(reqCtx, rawCh, cancel)
}

// GrokCLIAdapterOptions configures GrokCLIAdapter.
type GrokCLIAdapterOptions = CommonCLIOptions

// GrokCLIAdapter wraps the unmodified official `grok` CLI with argv-only execution.
type GrokCLIAdapter struct {
	opts GrokCLIAdapterOptions
}

// NewGrokCLIAdapter creates a GrokCLIAdapter.
func NewGrokCLIAdapter(opts GrokCLIAdapterOptions) *GrokCLIAdapter {
	return &GrokCLIAdapter{opts: opts}
}

func (a *GrokCLIAdapter) Name() string                     { return "grok-cli" }
func (a *GrokCLIAdapter) SupportedProviders() []ProviderId { return []ProviderId{ProviderGrok} }
func (a *GrokCLIAdapter) SupportedAuthModes() []AuthMode   { return []AuthMode{AuthModeCLI} }

// BuildArgs constructs the argv slice for `grok`, rejecting leading-dash model names and invalid effort values.
func (a *GrokCLIAdapter) BuildArgs(req InferenceRequest) ([]string, error) {
	model, err := validateCLIModel(req.Provider, req.Model)
	if err != nil {
		return nil, err
	}
	effort, err := validateCLIReasoningEffort(req.Provider, req.Model, req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(a.opts.ExtraArgs)+9)
	args = append(args, a.opts.ExtraArgs...)
	args = append(args, "--model", model, "--stream", "--output-format", "jsonl")
	if effort != "" {
		args = append(args, "--reasoning-effort", string(effort))
	}
	if req.MaxTokens != nil {
		args = append(args, "--max-tokens", strconv.Itoa(*req.MaxTokens))
	}
	return args, nil
}

// Stream runs `grok` and yields normalised StreamEvents.
func (a *GrokCLIAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	if err := ValidateInferenceRequest(req); err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	argv, err := a.BuildArgs(req)
	if err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	binary := a.opts.Binary
	if binary == "" {
		binary = "grok"
	}
	var reqID string
	if req.Metadata != nil {
		reqID = req.Metadata.RequestID
	}
	reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
	rawCh := streamCLIProcess(reqCtx, CLIStreamOptions{
		Binary:            binary,
		Argv:              argv,
		StdinText:         BuildSinglePrompt(req),
		Cwd:               a.opts.Cwd,
		Env:               a.opts.Env,
		InheritProcessEnv: a.opts.InheritProcessEnv,
		KillGraceMs:       a.opts.KillGraceMs,
		MaxLineBytes:      a.opts.MaxLineBytes,
		MaxStderrBytes:    a.opts.MaxStderrBytes,
		CommandFactory:    a.opts.CommandFactory,
		Provider:          req.Provider,
		Model:             req.Model,
		AuthMode:          AuthModeCLI,
		RequestID:         reqID,
		Clock:             a.opts.Clock,
	})
	return cancelOnClose(reqCtx, rawCh, cancel)
}

// ClaudeCLIAdapterOptions configures ClaudeCLIAdapter.
type ClaudeCLIAdapterOptions = CommonCLIOptions

// ClaudeCLIAdapter wraps the unmodified official `claude` CLI with argv-only execution.
type ClaudeCLIAdapter struct {
	opts ClaudeCLIAdapterOptions
}

// NewClaudeCLIAdapter creates a ClaudeCLIAdapter.
func NewClaudeCLIAdapter(opts ClaudeCLIAdapterOptions) *ClaudeCLIAdapter {
	return &ClaudeCLIAdapter{opts: opts}
}

func (a *ClaudeCLIAdapter) Name() string                     { return "claude-cli" }
func (a *ClaudeCLIAdapter) SupportedProviders() []ProviderId { return []ProviderId{ProviderClaude} }
func (a *ClaudeCLIAdapter) SupportedAuthModes() []AuthMode   { return []AuthMode{AuthModeCLI} }

// BuildArgs constructs the argv slice for `claude`, rejecting leading-dash model names and invalid effort values.
func (a *ClaudeCLIAdapter) BuildArgs(req InferenceRequest) ([]string, error) {
	model, err := validateCLIModel(req.Provider, req.Model)
	if err != nil {
		return nil, err
	}
	effort, err := validateCLIReasoningEffort(req.Provider, req.Model, req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(a.opts.ExtraArgs)+9)
	args = append(args, a.opts.ExtraArgs...)
	args = append(args, "-p", "--model", model, "--output-format", "stream-json", "--verbose")
	if effort != "" {
		args = append(args, "--effort", string(effort))
	}
	return args, nil
}

// Stream runs `claude` and yields normalised StreamEvents.
func (a *ClaudeCLIAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	if err := ValidateInferenceRequest(req); err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	argv, err := a.BuildArgs(req)
	if err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	binary := a.opts.Binary
	if binary == "" {
		binary = "claude"
	}
	var reqID string
	if req.Metadata != nil {
		reqID = req.Metadata.RequestID
	}
	reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
	rawCh := streamCLIProcess(reqCtx, CLIStreamOptions{
		Binary:            binary,
		Argv:              argv,
		StdinText:         BuildSinglePrompt(req),
		Cwd:               a.opts.Cwd,
		Env:               a.opts.Env,
		InheritProcessEnv: a.opts.InheritProcessEnv,
		KillGraceMs:       a.opts.KillGraceMs,
		MaxLineBytes:      a.opts.MaxLineBytes,
		MaxStderrBytes:    a.opts.MaxStderrBytes,
		CommandFactory:    a.opts.CommandFactory,
		Provider:          req.Provider,
		Model:             req.Model,
		AuthMode:          AuthModeCLI,
		RequestID:         reqID,
		Clock:             a.opts.Clock,
	})
	return cancelOnClose(reqCtx, rawCh, cancel)
}

// CodexCLIAdapterOptions configures CodexCLIAdapter.
type CodexCLIAdapterOptions = CommonCLIOptions

// CodexCLIAdapter wraps the unmodified official `codex` CLI with argv-only execution.
type CodexCLIAdapter struct {
	opts CodexCLIAdapterOptions
}

// NewCodexCLIAdapter creates a CodexCLIAdapter.
func NewCodexCLIAdapter(opts CodexCLIAdapterOptions) *CodexCLIAdapter {
	return &CodexCLIAdapter{opts: opts}
}

func (a *CodexCLIAdapter) Name() string                     { return "codex-cli" }
func (a *CodexCLIAdapter) SupportedProviders() []ProviderId { return []ProviderId{ProviderCodex} }
func (a *CodexCLIAdapter) SupportedAuthModes() []AuthMode   { return []AuthMode{AuthModeCLI} }

// BuildArgs constructs the argv slice for `codex`, rejecting leading-dash model names and invalid effort values.
func (a *CodexCLIAdapter) BuildArgs(req InferenceRequest) ([]string, error) {
	model, err := validateCLIModel(req.Provider, req.Model)
	if err != nil {
		return nil, err
	}
	effort, err := validateCLIReasoningEffort(req.Provider, req.Model, req.ReasoningEffort)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(a.opts.ExtraArgs)+8)
	args = append(args, a.opts.ExtraArgs...)
	args = append(args, "exec", "--json", "--model", model)
	if effort != "" {
		args = append(args, "-c", "model_reasoning_effort="+string(effort))
	}
	args = append(args, "-")
	return args, nil
}

// Stream runs `codex` and yields normalised StreamEvents.
func (a *CodexCLIAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	if err := ValidateInferenceRequest(req); err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	argv, err := a.BuildArgs(req)
	if err != nil {
		gwErr, _ := IsGatewayClientError(err)
		return singleErrorStream(req.Provider, req.Model, a.opts.Clock, gwErr)
	}
	binary := a.opts.Binary
	if binary == "" {
		binary = "codex"
	}
	var reqID string
	if req.Metadata != nil {
		reqID = req.Metadata.RequestID
	}
	reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
	rawCh := streamCLIProcess(reqCtx, CLIStreamOptions{
		Binary:            binary,
		Argv:              argv,
		StdinText:         BuildSinglePrompt(req),
		Cwd:               a.opts.Cwd,
		Env:               a.opts.Env,
		InheritProcessEnv: a.opts.InheritProcessEnv,
		KillGraceMs:       a.opts.KillGraceMs,
		MaxLineBytes:      a.opts.MaxLineBytes,
		MaxStderrBytes:    a.opts.MaxStderrBytes,
		CommandFactory:    a.opts.CommandFactory,
		Provider:          req.Provider,
		Model:             req.Model,
		AuthMode:          AuthModeCLI,
		RequestID:         reqID,
		Clock:             a.opts.Clock,
	})
	return cancelOnClose(reqCtx, rawCh, cancel)
}

func cancelOnClose(ctx context.Context, src <-chan StreamEvent, cancel context.CancelFunc) <-chan StreamEvent {
	out := make(chan StreamEvent, 32)
	go func() {
		defer close(out)
		defer cancel()
		for ev := range src {
			if ctx != nil && ctx.Err() != nil {
				if ev.Type == EventTypeError {
					trySendEvent(out, ev)
				}
				continue
			}
			if ctx == nil {
				out <- ev
				continue
			}
			select {
			case out <- ev:
			case <-ctx.Done():
				if ev.Type == EventTypeError {
					trySendEvent(out, ev)
				}
			}
		}
	}()
	return out
}
