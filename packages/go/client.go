package agentgateway

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// ClientConfig configures a new Client.
type ClientConfig struct {
	// Custom adapters evaluated before built-in adapters.
	Adapters []GatewayAdapter
	// Configuration for built-in CLI adapters.
	Claude *ClaudeCLIAdapterOptions
	Codex  *CodexCLIAdapterOptions
	Agy    *AgyCLIAdapterOptions
	Grok   *GrokCLIAdapterOptions
	// Configuration for the built-in direct HTTP API adapter (paid API keys & local only).
	HTTP *HttpApiAdapterOptions
	// Default attribution metadata merged into every request.
	DefaultMetadata *RequestMetadata
	// Injectable clock for deterministic timing in tests.
	Clock ClockFn
}

// Client routes inference requests to registered adapters and aggregates streaming responses.
type Client struct {
	adapters        []GatewayAdapter
	defaultMetadata *RequestMetadata
	httpOpts        HttpApiAdapterOptions
	clock           ClockFn
}

// NewClient creates a new AgentGateway Client with built-in CLI and HTTP adapters.
func NewClient(cfg ClientConfig) *Client {
	clk := resolveClock(cfg.Clock)

	claudeOpts := ClaudeCLIAdapterOptions{}
	if cfg.Claude != nil {
		claudeOpts = *cfg.Claude
	}
	if claudeOpts.Clock == nil {
		claudeOpts.Clock = clk
	}

	codexOpts := CodexCLIAdapterOptions{}
	if cfg.Codex != nil {
		codexOpts = *cfg.Codex
	}
	if codexOpts.Clock == nil {
		codexOpts.Clock = clk
	}

	agyOpts := AgyCLIAdapterOptions{}
	if cfg.Agy != nil {
		agyOpts = *cfg.Agy
	}
	if agyOpts.Clock == nil {
		agyOpts.Clock = clk
	}

	grokOpts := GrokCLIAdapterOptions{}
	if cfg.Grok != nil {
		grokOpts = *cfg.Grok
	}
	if grokOpts.Clock == nil {
		grokOpts.Clock = clk
	}

	httpOpts := HttpApiAdapterOptions{}
	if cfg.HTTP != nil {
		httpOpts = *cfg.HTTP
	}
	if httpOpts.Clock == nil {
		httpOpts.Clock = clk
	}

	builtIn := []GatewayAdapter{
		NewClaudeCLIAdapter(claudeOpts),
		NewCodexCLIAdapter(codexOpts),
		NewAgyCLIAdapter(agyOpts),
		NewGrokCLIAdapter(grokOpts),
		NewHttpApiAdapter(httpOpts),
	}

	adapters := make([]GatewayAdapter, 0, len(cfg.Adapters)+len(builtIn))
	adapters = append(adapters, cfg.Adapters...)
	adapters = append(adapters, builtIn...)

	return &Client{
		adapters:        adapters,
		defaultMetadata: cfg.DefaultMetadata,
		httpOpts:        httpOpts,
		clock:           clk,
	}
}

// Adapters returns a copy of the registered adapters in priority order.
func (c *Client) Adapters() []GatewayAdapter {
	out := make([]GatewayAdapter, len(c.adapters))
	copy(out, c.adapters)
	return out
}

// ResolveAdapter validates the request, enforces the OAuth guard for authMode "oauth",
// and selects the first matching adapter.
func (c *Client) ResolveAdapter(req InferenceRequest) (GatewayAdapter, error) {
	if err := ValidateInferenceRequest(req); err != nil {
		return nil, err
	}

	normalizedAuthMode := strings.ToLower(strings.TrimSpace(string(req.AuthMode)))
	if normalizedAuthMode == "oauth" || normalizedAuthMode == "oauth2" ||
		strings.HasPrefix(normalizedAuthMode, "oauth_") || strings.HasPrefix(normalizedAuthMode, "oauth-") {
		if err := AssertDirectHTTPAllowed(OAuthGuardInput{
			Provider:                   string(req.Provider),
			Model:                      req.Model,
			AuthMode:                   string(req.AuthMode),
			UnsafeAllowOAuthDirectHTTP: c.httpOpts.UnsafeAllowOAuthDirectHTTP,
		}); err != nil {
			return nil, err
		}
	}

	for _, adapter := range c.adapters {
		if !containsProvider(adapter.SupportedProviders(), req.Provider) {
			continue
		}
		if req.AuthMode != "" && !containsAuthMode(adapter.SupportedAuthModes(), req.AuthMode) {
			continue
		}
		return adapter, nil
	}

	msg := fmt.Sprintf("No adapter registered for provider %q", req.Provider)
	if req.AuthMode != "" {
		msg = fmt.Sprintf("No adapter registered for provider %q with authMode %q", req.Provider, req.AuthMode)
	}
	return nil, NewGatewayClientError(
		ErrorCodeProviderUnavailable,
		msg,
		WithProvider(string(req.Provider)),
		WithModel(req.Model),
	)
}

func (c *Client) enrichRequest(req InferenceRequest) InferenceRequest {
	merged := mergeMetadata(c.defaultMetadata, req.Metadata)
	if merged != nil {
		req.Metadata = merged
	}
	return req
}

// Stream resolves the adapter for req and returns a channel of normalised StreamEvents.
func (c *Client) Stream(ctx context.Context, req InferenceRequest) (<-chan StreamEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	enriched := c.enrichRequest(req)
	adapter, err := c.ResolveAdapter(enriched)
	if err != nil {
		return nil, err
	}
	return adapter.Stream(ctx, enriched), nil
}

// Generate streams req and collects all events into a single InferenceResponse.
func (c *Client) Generate(ctx context.Context, req InferenceRequest) (*InferenceResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	enriched := c.enrichRequest(req)
	stream, err := c.Stream(ctx, enriched)
	if err != nil {
		return nil, err
	}
	return CollectInferenceResponse(ctx, enriched, stream, c.clock)
}

type pendingToolDelta struct {
	id            string
	name          string
	argumentsJSON strings.Builder
}

// CollectInferenceResponse aggregates a StreamEvent channel into an InferenceResponse.
// If the stream yields an error event, CollectInferenceResponse returns that *GatewayClientError.
func CollectInferenceResponse(
	ctx context.Context,
	req InferenceRequest,
	stream <-chan StreamEvent,
	clock ClockFn,
) (*InferenceResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clk := resolveClock(clock)

	var (
		hasStartedAt       bool
		startedAtMs        int64
		ttftMs             *int64
		hasDuration        bool
		durationMs         int64
		textBuf            strings.Builder
		thinkingBuf        strings.Builder
		finishReason       = FinishReasonStop
		usage              = EmptyUsage()
		toolCalls          = make([]ToolCall, 0)
		emittedToolIndices = make(map[int]struct{})
		pendingToolDeltas  = make(map[int]*pendingToolDelta)
	)

	for {
		select {
		case <-ctx.Done():
			return nil, NormalizeError(ctx.Err(), NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
			})
		case ev, ok := <-stream:
			if !ok {
				goto done
			}
			switch ev.Type {
			case EventTypeStart:
				startedAtMs = ev.TimestampMs
				hasStartedAt = true

			case EventTypeThinkingDelta:
				if ttftMs == nil {
					v := ev.ElapsedMs
					ttftMs = &v
				}
				thinkingBuf.WriteString(ev.Delta)

			case EventTypeTextDelta:
				if ttftMs == nil {
					v := ev.ElapsedMs
					ttftMs = &v
				}
				textBuf.WriteString(ev.Delta)

			case EventTypeToolCallDelta:
				if ttftMs == nil {
					v := ev.ElapsedMs
					ttftMs = &v
				}
				idx := 0
				if ev.Index != nil {
					idx = *ev.Index
				}
				pending, exists := pendingToolDeltas[idx]
				if !exists {
					id := ev.ID
					if id == "" {
						id = fmt.Sprintf("tool_%d", idx)
					}
					name := ev.Name
					if name == "" {
						name = "unknown"
					}
					pending = &pendingToolDelta{id: id, name: name}
					pendingToolDeltas[idx] = pending
				} else {
					if ev.ID != "" {
						pending.id = ev.ID
					}
					if ev.Name != "" {
						pending.name = ev.Name
					}
				}
				pending.argumentsJSON.WriteString(ev.ArgumentsDelta)

			case EventTypeToolCall:
				if ttftMs == nil {
					v := ev.ElapsedMs
					ttftMs = &v
				}
				if ev.Index != nil {
					emittedToolIndices[*ev.Index] = struct{}{}
				}
				if ev.ToolCall != nil {
					toolCalls = append(toolCalls, *ev.ToolCall)
				}

			case EventTypeUsage:
				if ev.Usage != nil {
					usage = MergeUsage(usage, *ev.Usage)
				}

			case EventTypeDone:
				finishReason = ev.FinishReason
				if ev.DoneUsage != nil {
					usage = MergeUsage(usage, *UsageToPartial(*ev.DoneUsage))
				} else if ev.Usage != nil {
					usage = MergeUsage(usage, *ev.Usage)
				}
				if ev.Timing != nil {
					startedAtMs = ev.Timing.StartedAtMs
					hasStartedAt = true
					if ev.Timing.TtftMs != nil {
						v := *ev.Timing.TtftMs
						ttftMs = &v
					}
					durationMs = ev.Timing.DurationMs
					hasDuration = true
				} else {
					durationMs = ev.ElapsedMs
					hasDuration = true
				}

			case EventTypeError:
				if ev.Error != nil {
					return nil, ev.Error
				}
				return nil, NewGatewayClientError(
					ErrorCodeUpstreamError,
					"Stream emitted an empty error event",
					WithProvider(string(req.Provider)),
					WithModel(req.Model),
				)
			}
		}
	}

done:
	if len(pendingToolDeltas) > 0 {
		indices := make([]int, 0, len(pendingToolDeltas))
		for idx := range pendingToolDeltas {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		for _, idx := range indices {
			if _, emitted := emittedToolIndices[idx]; emitted {
				continue
			}
			pending := pendingToolDeltas[idx]
			argsJSON := pending.argumentsJSON.String()
			if argsJSON == "" {
				argsJSON = "{}"
			}
			toolCalls = append(toolCalls, ToolCall{
				ID:            pending.id,
				Name:          pending.name,
				ArgumentsJSON: argsJSON,
				Arguments:     safeParseJSON(argsJSON),
			})
		}
	}

	if !hasStartedAt {
		startedAtMs = clk()
	}
	if !hasDuration {
		d := clk() - startedAtMs
		if d < 0 {
			d = 0
		}
		durationMs = d
	}

	return &InferenceResponse{
		Text:         textBuf.String(),
		Thinking:     thinkingBuf.String(),
		ToolCalls:    toolCalls,
		FinishReason: finishReason,
		Usage:        usage,
		Timing: TimingMetrics{
			StartedAtMs: startedAtMs,
			TtftMs:      ttftMs,
			DurationMs:  durationMs,
		},
		Provider: req.Provider,
		Model:    req.Model,
	}, nil
}

func mergeMetadata(defaults, override *RequestMetadata) *RequestMetadata {
	if defaults == nil && override == nil {
		return nil
	}
	out := &RequestMetadata{}
	if defaults != nil {
		*out = *defaults
		if len(defaults.Tags) > 0 {
			out.Tags = make(map[string]string, len(defaults.Tags))
			for k, v := range defaults.Tags {
				out.Tags[k] = v
			}
		}
	}
	if override != nil {
		if override.Project != "" {
			out.Project = override.Project
		}
		if override.Issue != "" {
			out.Issue = override.Issue
		}
		if override.Agent != "" {
			out.Agent = override.Agent
		}
		if override.SessionID != "" {
			out.SessionID = override.SessionID
		}
		if override.RequestID != "" {
			out.RequestID = override.RequestID
		}
		if len(override.Tags) > 0 {
			if out.Tags == nil {
				out.Tags = make(map[string]string, len(override.Tags))
			}
			for k, v := range override.Tags {
				out.Tags[k] = v
			}
		}
	}
	return out
}

func containsProvider(list []ProviderId, target ProviderId) bool {
	for _, p := range list {
		if p == target {
			return true
		}
	}
	return false
}

func containsAuthMode(list []AuthMode, target AuthMode) bool {
	for _, m := range list {
		if m == target {
			return true
		}
	}
	return false
}

func withRequestTimeout(ctx context.Context, timeoutMs *int64) (context.Context, context.CancelFunc) {
	if timeoutMs != nil && *timeoutMs > 0 {
		return context.WithTimeout(ctx, msToDuration(*timeoutMs))
	}
	return ctx, func() {}
}
