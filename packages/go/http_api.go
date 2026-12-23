package agentgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// HttpProtocolDialect identifies the wire protocol spoken by an HTTP inference endpoint.
type HttpProtocolDialect string

const (
	DialectOpenAI    HttpProtocolDialect = "openai"
	DialectAnthropic HttpProtocolDialect = "anthropic"
	DialectGemini    HttpProtocolDialect = "gemini"
)

// HttpProviderEndpointConfig configures a single provider endpoint for HttpApiAdapter.
type HttpProviderEndpointConfig struct {
	BaseURL          string
	APIKey           string
	Dialect          HttpProtocolDialect
	Headers          map[string]string
	CredentialType   string
	AnthropicVersion string
}

// HttpApiAdapterOptions configures HttpApiAdapter.
type HttpApiAdapterOptions struct {
	Providers      map[ProviderId]HttpProviderEndpointConfig
	DefaultBaseURL string
	DefaultAPIKey  string
	DefaultDialect HttpProtocolDialect
	DefaultHeaders map[string]string
	Pricing        map[string]ModelPricing
	// DANGEROUS OVERRIDE: Allows direct HTTP requests with OAuth tokens or authMode "oauth".
	// Default: false (hard P0 OAuth guard active).
	UnsafeAllowOAuthDirectHTTP bool
	// Allow per-request adapterOptions["baseUrl"] overrides (default: false).
	// Even when true, configured API keys are never forwarded across origins,
	// and cloud metadata hosts are blocked.
	AllowPerRequestBaseURL bool
	MaxLineBytes           int
	MaxEventBytes          int
	MaxErrorBodyBytes      int
	// Injectable http.RoundTripper for deterministic tests.
	Transport http.RoundTripper
	Clock     ClockFn
}

const defaultMaxErrorBodyBytes = 8_192

var blockedMetadataHosts = map[string]struct{}{
	"169.254.169.254":          {},
	"169.254.170.2":            {},
	"fd00:ec2::254":            {},
	"[fd00:ec2::254]":          {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
}

type defaultEndpoint struct {
	BaseURL string
	Dialect HttpProtocolDialect
}

var defaultEndpoints = map[ProviderId]defaultEndpoint{
	ProviderOpenAI:        {BaseURL: "https://api.openai.com/v1", Dialect: DialectOpenAI},
	ProviderAnthropic:     {BaseURL: "https://api.anthropic.com", Dialect: DialectAnthropic},
	ProviderGemini:        {BaseURL: "https://generativelanguage.googleapis.com/v1beta", Dialect: DialectGemini},
	ProviderXAI:           {BaseURL: "https://api.x.ai/v1", Dialect: DialectOpenAI},
	ProviderZAI:           {BaseURL: "https://api.z.ai/api/paas/v4", Dialect: DialectOpenAI},
	ProviderOpenCode:      {BaseURL: "https://opencode.ai/zen/v1", Dialect: DialectOpenAI},
	ProviderSubq:          {BaseURL: "https://api.subq.ai/v1", Dialect: DialectOpenAI},
	ProviderBedrockMantle: {BaseURL: "https://bedrock-mantle.us-east-1.amazonaws.com/v1", Dialect: DialectOpenAI},
	ProviderLocal:         {BaseURL: "http://127.0.0.1:11434/v1", Dialect: DialectOpenAI},
}

var httpSupportedProviders = []ProviderId{
	ProviderOpenAI,
	ProviderAnthropic,
	ProviderGemini,
	ProviderXAI,
	ProviderZAI,
	ProviderOpenCode,
	ProviderSubq,
	ProviderBedrockMantle,
	ProviderLocal,
}

type resolvedEndpoint struct {
	BaseURL          string
	Dialect          HttpProtocolDialect
	APIKey           string
	Headers          map[string]string
	CredentialTypes  []string
	AnthropicVersion string
}

// HttpApiAdapter performs direct HTTP streaming for genuine paid API keys and local endpoints ONLY.
// It enforces the hard P0 OAuth guard before any network I/O occurs.
type HttpApiAdapter struct {
	opts HttpApiAdapterOptions
}

// NewHttpApiAdapter creates an HttpApiAdapter.
func NewHttpApiAdapter(opts HttpApiAdapterOptions) *HttpApiAdapter {
	return &HttpApiAdapter{opts: opts}
}

func (a *HttpApiAdapter) Name() string { return "http-api" }

func (a *HttpApiAdapter) SupportedProviders() []ProviderId {
	out := make([]ProviderId, len(httpSupportedProviders))
	copy(out, httpSupportedProviders)
	return out
}

func (a *HttpApiAdapter) SupportedAuthModes() []AuthMode {
	return []AuthMode{AuthModeAPIKey, AuthModeLocal}
}

func parseAndValidateBaseURL(rawURL string, isPerRequestOverride bool, provider ProviderId, model string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Invalid HTTP baseUrl for provider %q", provider),
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Unsupported HTTP baseUrl scheme %q for provider %q", parsed.Scheme, provider),
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	hostLower := strings.ToLower(parsed.Hostname())
	if _, blocked := blockedMetadataHosts[hostLower]; isPerRequestOverride && blocked {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Blocked metadata host in per-request baseUrl for provider %q", provider),
			WithProvider(string(provider)),
			WithModel(model),
		)
	}
	return parsed, nil
}

func urlOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func (a *HttpApiAdapter) resolveEndpoint(req InferenceRequest) (*resolvedEndpoint, error) {
	providerCfg := a.opts.Providers[req.Provider]
	defaults := defaultEndpoints[req.Provider]
	adapterOpts := req.AdapterOptions

	configuredBaseURL := providerCfg.BaseURL
	if configuredBaseURL == "" {
		configuredBaseURL = a.opts.DefaultBaseURL
	}
	if configuredBaseURL == "" {
		configuredBaseURL = defaults.BaseURL
	}

	var requestedBaseURL string
	hasRequestedBaseURL := false
	if adapterOpts != nil {
		if raw, ok := adapterOpts["baseUrl"].(string); ok {
			requestedBaseURL = raw
			hasRequestedBaseURL = true
		}
	}

	if hasRequestedBaseURL && !a.opts.AllowPerRequestBaseURL {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"Per-request adapterOptions.baseUrl overrides are disabled. Configure Providers[<id>].BaseURL or set AllowPerRequestBaseURL: true.",
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}

	baseURL := configuredBaseURL
	if hasRequestedBaseURL {
		baseURL = requestedBaseURL
	}
	if baseURL == "" {
		return nil, NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("No HTTP baseUrl configured for provider %q", req.Provider),
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}

	parsedTarget, err := parseAndValidateBaseURL(baseURL, hasRequestedBaseURL, req.Provider, req.Model)
	if err != nil {
		return nil, err
	}

	dialect := providerCfg.Dialect
	if dialect == "" {
		dialect = a.opts.DefaultDialect
	}
	if dialect == "" {
		dialect = defaults.Dialect
	}
	if dialect == "" {
		dialect = DialectOpenAI
	}

	var requestedAPIKey string
	hasRequestedAPIKey := false
	if adapterOpts != nil {
		if raw, ok := adapterOpts["apiKey"].(string); ok {
			requestedAPIKey = raw
			hasRequestedAPIKey = true
		}
	}

	configuredAPIKey := providerCfg.APIKey
	if configuredAPIKey == "" {
		configuredAPIKey = a.opts.DefaultAPIKey
	}

	// Never forward a configured API key to a different origin via per-request baseUrl override.
	if hasRequestedBaseURL && configuredBaseURL != "" && !hasRequestedAPIKey {
		parsedConfigured, err := url.Parse(configuredBaseURL)
		if err != nil || urlOrigin(parsedConfigured) != urlOrigin(parsedTarget) {
			configuredAPIKey = ""
		}
	}

	apiKey := configuredAPIKey
	if hasRequestedAPIKey {
		apiKey = requestedAPIKey
	}

	headers := make(map[string]string)
	for k, v := range a.opts.DefaultHeaders {
		headers[k] = v
	}
	for k, v := range providerCfg.Headers {
		headers[k] = v
	}
	if adapterOpts != nil {
		switch rawHeaders := adapterOpts["headers"].(type) {
		case map[string]string:
			for k, v := range rawHeaders {
				headers[k] = v
			}
		case map[string]any:
			for k, v := range rawHeaders {
				if s, ok := v.(string); ok {
					headers[k] = s
				}
			}
		}
	}

	var credTypes []string
	if providerCfg.CredentialType != "" {
		credTypes = append(credTypes, providerCfg.CredentialType)
	}
	if adapterOpts != nil {
		if ct, ok := adapterOpts["credentialType"].(string); ok && ct != "" {
			credTypes = append(credTypes, ct)
		}
	}

	anthropicVersion := providerCfg.AnthropicVersion
	if anthropicVersion == "" {
		anthropicVersion = "2023-06-01"
	}

	return &resolvedEndpoint{
		BaseURL:          strings.TrimRight(baseURL, "/"),
		Dialect:          dialect,
		APIKey:           apiKey,
		Headers:          headers,
		CredentialTypes:  credTypes,
		AnthropicVersion: anthropicVersion,
	}, nil
}

func hasHeaderCaseInsensitive(headers map[string]string, target string) bool {
	for k := range headers {
		if strings.EqualFold(k, target) {
			return true
		}
	}
	return false
}

func (a *HttpApiAdapter) buildRequest(req InferenceRequest, endpoint *resolvedEndpoint) (targetURL string, headers map[string]string, body []byte, err error) {
	system, messages := NormalizeMessages(req)
	headers = map[string]string{
		"content-type": "application/json",
		"accept":       "text/event-stream",
	}
	for k, v := range endpoint.Headers {
		headers[k] = v
	}

	switch endpoint.Dialect {
	case DialectAnthropic:
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "x-api-key") {
			headers["x-api-key"] = endpoint.APIKey
		}
		if !hasHeaderCaseInsensitive(headers, "anthropic-version") {
			headers["anthropic-version"] = endpoint.AnthropicVersion
		}
		maxTokens := 4096
		if req.MaxTokens != nil {
			maxTokens = *req.MaxTokens
		}
		msgs := make([]map[string]any, 0, len(messages))
		for _, m := range messages {
			role := "user"
			if m.Role == RoleAssistant {
				role = "assistant"
			}
			msgs = append(msgs, map[string]any{
				"role":    role,
				"content": ContentToPlainText(m.Content),
			})
		}
		payload := map[string]any{
			"model":      req.Model,
			"stream":     true,
			"max_tokens": maxTokens,
			"messages":   msgs,
		}
		if system != "" {
			payload["system"] = system
		}
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if len(req.Tools) > 0 {
			tools := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				tools = append(tools, map[string]any{
					"name":         t.Name,
					"description":  t.Description,
					"input_schema": t.InputSchema,
				})
			}
			payload["tools"] = tools
		}
		if req.ReasoningEffort != "" && req.ReasoningEffort != ReasoningEffortNone {
			payload["thinking"] = map[string]any{"type": "enabled", "budget_tokens": 2048}
		}
		if strings.HasSuffix(endpoint.BaseURL, "/v1/messages") {
			targetURL = endpoint.BaseURL
		} else {
			targetURL = endpoint.BaseURL + "/v1/messages"
		}
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err

	case DialectGemini:
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "x-goog-api-key") {
			headers["x-goog-api-key"] = endpoint.APIKey
		}
		contents := make([]map[string]any, 0, len(messages))
		for _, m := range messages {
			role := "user"
			if m.Role == RoleAssistant {
				role = "model"
			}
			contents = append(contents, map[string]any{
				"role":  role,
				"parts": []map[string]any{{"text": ContentToPlainText(m.Content)}},
			})
		}
		payload := map[string]any{
			"contents": contents,
		}
		if system != "" {
			payload["systemInstruction"] = map[string]any{
				"parts": []map[string]any{{"text": system}},
			}
		}
		genCfg := map[string]any{}
		if req.Temperature != nil {
			genCfg["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil {
			genCfg["maxOutputTokens"] = *req.MaxTokens
		}
		if req.ResponseFormat != nil {
			switch req.ResponseFormat.Type {
			case "json_object":
				genCfg["responseMimeType"] = "application/json"
			case "json_schema":
				genCfg["responseMimeType"] = "application/json"
				if req.ResponseFormat.JSONSchema != nil {
					genCfg["responseSchema"] = req.ResponseFormat.JSONSchema.Schema
				}
			}
		}
		if len(genCfg) > 0 {
			payload["generationConfig"] = genCfg
		}
		if len(req.Tools) > 0 {
			decls := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				decls = append(decls, map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.InputSchema,
				})
			}
			payload["tools"] = []map[string]any{{"functionDeclarations": decls}}
		}
		targetURL = fmt.Sprintf("%s/models/%s:streamGenerateContent?alt=sse", endpoint.BaseURL, url.PathEscape(req.Model))
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err

	default:
		// OpenAI-compatible dialect
		if endpoint.APIKey != "" && !hasHeaderCaseInsensitive(headers, "authorization") {
			headers["authorization"] = "Bearer " + endpoint.APIKey
		}
		openAIMsgs := make([]map[string]any, 0, len(messages)+1)
		if system != "" {
			openAIMsgs = append(openAIMsgs, map[string]any{"role": "system", "content": system})
		}
		for _, m := range messages {
			msg := map[string]any{
				"role":    string(m.Role),
				"content": ContentToPlainText(m.Content),
			}
			if m.Name != "" {
				msg["name"] = m.Name
			}
			if m.ToolCallID != "" {
				msg["tool_call_id"] = m.ToolCallID
			}
			openAIMsgs = append(openAIMsgs, msg)
		}
		payload := map[string]any{
			"model":          req.Model,
			"stream":         true,
			"stream_options": map[string]any{"include_usage": true},
			"messages":       openAIMsgs,
		}
		if req.Temperature != nil {
			payload["temperature"] = *req.Temperature
		}
		if req.MaxTokens != nil {
			payload["max_tokens"] = *req.MaxTokens
		}
		if req.ReasoningEffort != "" && req.ReasoningEffort != ReasoningEffortNone {
			payload["reasoning_effort"] = string(req.ReasoningEffort)
		}
		if len(req.Tools) > 0 {
			tools := make([]map[string]any, 0, len(req.Tools))
			for _, t := range req.Tools {
				fn := map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.InputSchema,
				}
				if t.Strict != nil {
					fn["strict"] = *t.Strict
				}
				tools = append(tools, map[string]any{
					"type":     "function",
					"function": fn,
				})
			}
			payload["tools"] = tools
		}
		if req.ResponseFormat != nil {
			switch req.ResponseFormat.Type {
			case "json_object":
				payload["response_format"] = map[string]any{"type": "json_object"}
			case "json_schema":
				if req.ResponseFormat.JSONSchema != nil {
					strict := true
					if req.ResponseFormat.JSONSchema.Strict != nil {
						strict = *req.ResponseFormat.JSONSchema.Strict
					}
					payload["response_format"] = map[string]any{
						"type": "json_schema",
						"json_schema": map[string]any{
							"name":        req.ResponseFormat.JSONSchema.Name,
							"description": req.ResponseFormat.JSONSchema.Description,
							"schema":      req.ResponseFormat.JSONSchema.Schema,
							"strict":      strict,
						},
					}
				}
			}
		}
		if strings.HasSuffix(endpoint.BaseURL, "/chat/completions") {
			targetURL = endpoint.BaseURL
		} else {
			targetURL = endpoint.BaseURL + "/chat/completions"
		}
		body, err = json.Marshal(payload)
		return targetURL, headers, body, err
	}
}

func mapOpenAIFinishReason(reason string) FinishReason {
	switch reason {
	case "stop":
		return FinishReasonStop
	case "length":
		return FinishReasonLength
	case "tool_calls", "function_call":
		return FinishReasonToolCalls
	case "content_filter":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func mapAnthropicStopReason(reason string) FinishReason {
	switch reason {
	case "end_turn", "stop_sequence":
		return FinishReasonStop
	case "max_tokens":
		return FinishReasonLength
	case "tool_use":
		return FinishReasonToolCalls
	case "refusal":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func mapGeminiFinishReason(reason string) FinishReason {
	switch reason {
	case "STOP":
		return FinishReasonStop
	case "MAX_TOKENS":
		return FinishReasonLength
	case "SAFETY", "RECITATION", "PROHIBITED_CONTENT":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func readBoundedErrorBody(r io.Reader, maxBytes int) string {
	if r == nil {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxErrorBodyBytes
	}
	limited := io.LimitReader(r, int64(maxBytes))
	data, _ := io.ReadAll(limited)
	return string(data)
}

// Stream performs a direct HTTP streaming inference request and returns a channel of StreamEvents.
func (a *HttpApiAdapter) Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent {
	ch := make(chan StreamEvent, 32)

	go func() {
		defer close(ch)

		if ctx == nil {
			ctx = context.Background()
		}
		reqCtx, cancel := withRequestTimeout(ctx, req.TimeoutMs)
		defer cancel()

		events := NewEventFactory(req.Provider, req.Model, a.opts.Clock)

		if err := ValidateInferenceRequest(req); err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(ch, events.Error(gwErr))
			return
		}

		endpoint, err := a.resolveEndpoint(req)
		if err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(ch, events.Error(gwErr))
			return
		}

		secretsToRedact := make([]string, 0, 1+len(endpoint.Headers))
		if endpoint.APIKey != "" {
			secretsToRedact = append(secretsToRedact, endpoint.APIKey)
		}
		for _, v := range endpoint.Headers {
			if v != "" {
				secretsToRedact = append(secretsToRedact, v)
			}
		}

		// Hard P0 OAuth guard: runs BEFORE any network I/O.
		if err := AssertDirectHTTPAllowed(OAuthGuardInput{
			Provider:                   string(req.Provider),
			Model:                      req.Model,
			AuthMode:                   string(req.AuthMode),
			CredentialTypes:            endpoint.CredentialTypes,
			APIKey:                     endpoint.APIKey,
			BaseURL:                    endpoint.BaseURL,
			Headers:                    endpoint.Headers,
			UnsafeAllowOAuthDirectHTTP: a.opts.UnsafeAllowOAuthDirectHTTP,
		}); err != nil {
			gwErr, _ := IsGatewayClientError(err)
			sendEvent(ch, events.Error(gwErr))
			return
		}

		// Reject CR/LF in API key or header names/values.
		if strings.ContainsAny(endpoint.APIKey, "\r\n") {
			sendEvent(ch, events.Error(NewGatewayClientError(
				ErrorCodeInvalidRequest,
				fmt.Sprintf("Invalid API key for provider %q: header values must not contain CR or LF characters", req.Provider),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
			)))
			return
		}
		for hName, hVal := range endpoint.Headers {
			if strings.ContainsAny(hName, "\r\n") || strings.ContainsAny(hVal, "\r\n") {
				cleanName := strings.NewReplacer("\r", "", "\n", "").Replace(hName)
				sendEvent(ch, events.Error(NewGatewayClientError(
					ErrorCodeInvalidRequest,
					fmt.Sprintf("Invalid HTTP header %q: must not contain CR or LF characters", cleanName),
					WithProvider(string(req.Provider)),
					WithModel(req.Model),
				)))
				return
			}
		}

		if err := reqCtx.Err(); err != nil {
			sendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		targetURL, headers, bodyBytes, err := a.buildRequest(req, endpoint)
		if err != nil {
			sendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			sendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		for k, v := range headers {
			httpReq.Header.Set(k, v)
		}

		effectiveAuthMode := req.AuthMode
		if effectiveAuthMode == "" {
			if req.Provider == ProviderLocal {
				effectiveAuthMode = AuthModeLocal
			} else {
				effectiveAuthMode = AuthModeAPIKey
			}
		}
		var reqID string
		if req.Metadata != nil {
			reqID = req.Metadata.RequestID
		}
		sendEvent(ch, events.Start(effectiveAuthMode, reqID))

		httpClient := &http.Client{
			Transport: a.opts.Transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		resp, err := httpClient.Do(httpReq)
		if err != nil {
			sendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			sendEvent(ch, events.Error(NewGatewayClientError(
				ErrorCodeUpstreamError,
				fmt.Sprintf("HTTP %d redirect from %s rejected to prevent credential forwarding", resp.StatusCode, req.Provider),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
				WithStatusCode(resp.StatusCode),
				WithRetryable(false),
			)))
			return
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			rawBody := readBoundedErrorBody(resp.Body, a.opts.MaxErrorBodyBytes)
			if len(rawBody) > 500 {
				rawBody = rawBody[:500]
			}
			errorBody := RedactSecrets(rawBody, secretsToRedact...)
			if errorBody == "" {
				errorBody = http.StatusText(resp.StatusCode)
			}
			code := ClassifyHTTPStatus(resp.StatusCode)
			sendEvent(ch, events.Error(NewGatewayClientError(
				code,
				fmt.Sprintf("HTTP %d from %s: %s", resp.StatusCode, req.Provider, errorBody),
				WithProvider(string(req.Provider)),
				WithModel(req.Model),
				WithStatusCode(resp.StatusCode),
			)))
			return
		}

		var (
			ttftMs       *int64
			usage        = EmptyUsage()
			finishReason = FinishReasonStop
			pendingTools = make(map[int]*pendingToolDelta)
			emittedError bool
		)
		recordFirstToken := func() {
			if ttftMs == nil {
				v := events.Elapsed()
				ttftMs = &v
			}
		}

		errAbortStream := errors.New("stream error emitted")

		sseErr := parseSSEStream(reqCtx, resp.Body, sseParseOptions{
			MaxLineBytes:  a.opts.MaxLineBytes,
			MaxEventBytes: a.opts.MaxEventBytes,
		}, func(sse sseMessage) error {
			data := strings.TrimSpace(sse.Data)
			if data == "" || data == "[DONE]" {
				return nil
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(data), &parsed); err != nil || parsed == nil {
				return nil
			}

			switch endpoint.Dialect {
			case DialectAnthropic:
				eventType := sse.Event
				if eventType == "" {
					eventType, _ = asString(parsed["type"])
				}
				idx := 0
				if v, ok := asInt64(parsed["index"]); ok {
					idx = int(v)
				}
				switch eventType {
				case "message_start":
					if msg, ok := asMap(parsed["message"]); ok {
						if u, ok := asMap(msg["usage"]); ok {
							patch := PartialUsageMetrics{}
							hasAny := false
							if v, ok := asInt64(u["input_tokens"]); ok {
								patch.InputTokens = int64Ptr(v)
								hasAny = true
							}
							if v, ok := asInt64(u["cache_read_input_tokens"]); ok {
								patch.CacheReadTokens = int64Ptr(v)
								hasAny = true
							}
							if v, ok := asInt64(u["cache_creation_input_tokens"]); ok {
								patch.CacheWriteTokens = int64Ptr(v)
								hasAny = true
							}
							if hasAny {
								usage = MergeUsage(usage, patch)
								sendEvent(ch, events.Usage(patch))
							}
						}
					}
				case "content_block_start":
					if block, ok := asMap(parsed["content_block"]); ok {
						if bType, _ := asString(block["type"]); bType == "tool_use" {
							id, _ := asString(block["id"])
							if id == "" {
								id = fmt.Sprintf("tool_%d", idx)
							}
							name, _ := asString(block["name"])
							if name == "" {
								name = "unknown"
							}
							pendingTools[idx] = &pendingToolDelta{id: id, name: name}
						}
					}
				case "content_block_delta":
					if delta, ok := asMap(parsed["delta"]); ok {
						deltaType, _ := asString(delta["type"])
						switch deltaType {
						case "thinking_delta":
							if t, ok := asString(delta["thinking"]); ok {
								recordFirstToken()
								sendEvent(ch, events.ThinkingDelta(t, intPtr(idx)))
							}
						case "text_delta":
							if t, ok := asString(delta["text"]); ok {
								recordFirstToken()
								sendEvent(ch, events.TextDelta(t, intPtr(idx)))
							}
						case "input_json_delta":
							if pj, ok := asString(delta["partial_json"]); ok {
								recordFirstToken()
								if pending, exists := pendingTools[idx]; exists {
									pending.argumentsJSON.WriteString(pj)
									sendEvent(ch, events.ToolCallDelta(idx, pending.id, pending.name, pj))
								}
							}
						}
					}
				case "content_block_stop":
					if pending, exists := pendingTools[idx]; exists {
						delete(pendingTools, idx)
						argsJSON := pending.argumentsJSON.String()
						if argsJSON == "" {
							argsJSON = "{}"
						}
						sendEvent(ch, events.ToolCall(ToolCall{
							ID:            pending.id,
							Name:          pending.name,
							ArgumentsJSON: argsJSON,
							Arguments:     safeParseJSON(argsJSON),
						}, intPtr(idx)))
					}
				case "message_delta":
					if delta, ok := asMap(parsed["delta"]); ok {
						if sr, ok := asString(delta["stop_reason"]); ok {
							finishReason = mapAnthropicStopReason(sr)
						}
					}
					if u, ok := asMap(parsed["usage"]); ok {
						if v, ok := asInt64(u["output_tokens"]); ok {
							patch := PartialUsageMetrics{OutputTokens: int64Ptr(v)}
							usage = MergeUsage(usage, patch)
							sendEvent(ch, events.Usage(patch))
						}
					}
				case "error":
					msg := "Anthropic streaming error"
					if errObj, ok := asMap(parsed["error"]); ok {
						if m, ok := asString(errObj["message"]); ok && m != "" {
							msg = m
						}
					}
					emittedError = true
					sendEvent(ch, events.Error(NormalizeError(errors.New(msg), NormalizeErrorOptions{
						Provider: string(req.Provider),
						Model:    req.Model,
						Secrets:  secretsToRedact,
					})))
					return errAbortStream
				}

			case DialectGemini:
				if candidates, ok := parsed["candidates"].([]any); ok && len(candidates) > 0 {
					if candidate, ok := asMap(candidates[0]); ok {
						if content, ok := asMap(candidate["content"]); ok {
							if parts, ok := content["parts"].([]any); ok {
								for i, rawPart := range parts {
									part, ok := asMap(rawPart)
									if !ok {
										continue
									}
									isThought, _ := part["thought"].(bool)
									if isThought {
										if t, ok := asString(part["text"]); ok {
											recordFirstToken()
											sendEvent(ch, events.ThinkingDelta(t, intPtr(i)))
										}
									} else if t, ok := asString(part["text"]); ok {
										recordFirstToken()
										sendEvent(ch, events.TextDelta(t, intPtr(i)))
									} else if fc, ok := asMap(part["functionCall"]); ok {
										recordFirstToken()
										args := fc["args"]
										if args == nil {
											args = map[string]any{}
										}
										var argsJSON string
										var parsedArgs any
										if s, ok := asString(args); ok {
											argsJSON = s
											parsedArgs = safeParseJSON(s)
										} else {
											b, _ := json.Marshal(args)
											argsJSON = string(b)
											parsedArgs = args
										}
										id, _ := asString(fc["id"])
										if id == "" {
											id = fmt.Sprintf("gemini_tool_%d", i)
										}
										name, _ := asString(fc["name"])
										if name == "" {
											name = "unknown"
										}
										sendEvent(ch, events.ToolCall(ToolCall{
											ID:            id,
											Name:          name,
											ArgumentsJSON: argsJSON,
											Arguments:     parsedArgs,
										}, intPtr(i)))
									}
								}
							}
						}
						if fr, ok := asString(candidate["finishReason"]); ok && fr != "" {
							finishReason = mapGeminiFinishReason(fr)
						}
					}
				}
				if usageMeta, ok := asMap(parsed["usageMetadata"]); ok {
					patch := PartialUsageMetrics{}
					hasAny := false
					if v, ok := asInt64(usageMeta["promptTokenCount"]); ok {
						patch.InputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["candidatesTokenCount"]); ok {
						patch.OutputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["thoughtsTokenCount"]); ok {
						patch.ReasoningTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(usageMeta["cachedContentTokenCount"]); ok {
						patch.CacheReadTokens = int64Ptr(v)
						hasAny = true
					}
					if hasAny {
						usage = MergeUsage(usage, patch)
						sendEvent(ch, events.Usage(patch))
					}
				}

			default:
				// OpenAI-compatible SSE chunk
				if choices, ok := parsed["choices"].([]any); ok && len(choices) > 0 {
					if choice, ok := asMap(choices[0]); ok {
						if delta, ok := asMap(choice["delta"]); ok {
							reasoning, _ := asString(delta["reasoning_content"])
							if reasoning == "" {
								reasoning, _ = asString(delta["reasoning"])
							}
							if reasoning != "" {
								recordFirstToken()
								sendEvent(ch, events.ThinkingDelta(reasoning, nil))
							}
							if content, ok := asString(delta["content"]); ok && content != "" {
								recordFirstToken()
								sendEvent(ch, events.TextDelta(content, nil))
							}
							if tcs, ok := delta["tool_calls"].([]any); ok {
								for _, rawTC := range tcs {
									tc, ok := asMap(rawTC)
									if !ok {
										continue
									}
									idx := 0
									if v, ok := asInt64(tc["index"]); ok {
										idx = int(v)
									}
									pending, exists := pendingTools[idx]
									if !exists {
										id, _ := asString(tc["id"])
										if id == "" {
											id = fmt.Sprintf("call_%d", idx)
										}
										pending = &pendingToolDelta{id: id}
										pendingTools[idx] = pending
									} else if id, ok := asString(tc["id"]); ok && id != "" {
										pending.id = id
									}
									var argDelta string
									if fn, ok := asMap(tc["function"]); ok {
										if name, ok := asString(fn["name"]); ok && name != "" {
											pending.name = name
										}
										argDelta, _ = asString(fn["arguments"])
									}
									pending.argumentsJSON.WriteString(argDelta)
									recordFirstToken()
									sendEvent(ch, events.ToolCallDelta(idx, pending.id, pending.name, argDelta))
								}
							}
						}
						if fr, ok := asString(choice["finish_reason"]); ok && fr != "" {
							finishReason = mapOpenAIFinishReason(fr)
						}
					}
				}
				if rawUsage, ok := asMap(parsed["usage"]); ok {
					patch := PartialUsageMetrics{}
					hasAny := false
					if v, ok := asInt64(rawUsage["prompt_tokens"]); ok {
						patch.InputTokens = int64Ptr(v)
						hasAny = true
					}
					if v, ok := asInt64(rawUsage["completion_tokens"]); ok {
						patch.OutputTokens = int64Ptr(v)
						hasAny = true
					}
					if compDetails, ok := asMap(rawUsage["completion_tokens_details"]); ok {
						if v, ok := asInt64(compDetails["reasoning_tokens"]); ok {
							patch.ReasoningTokens = int64Ptr(v)
							hasAny = true
						}
					}
					if promptDetails, ok := asMap(rawUsage["prompt_tokens_details"]); ok {
						if v, ok := asInt64(promptDetails["cached_tokens"]); ok {
							patch.CacheReadTokens = int64Ptr(v)
							hasAny = true
						}
					}
					if hasAny {
						usage = MergeUsage(usage, patch)
						sendEvent(ch, events.Usage(patch))
					}
				}
			}

			return nil
		})

		if emittedError {
			return
		}
		if sseErr != nil {
			sendEvent(ch, events.Error(NormalizeError(sseErr, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}
		if err := reqCtx.Err(); err != nil {
			sendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(req.Provider),
				Model:    req.Model,
				Secrets:  secretsToRedact,
			})))
			return
		}

		// Emit completed OpenAI-style streamed tool calls in deterministic index order.
		if len(pendingTools) > 0 {
			indices := make([]int, 0, len(pendingTools))
			for idx := range pendingTools {
				indices = append(indices, idx)
			}
			sort.Ints(indices)
			for _, idx := range indices {
				pending := pendingTools[idx]
				name := pending.name
				if name == "" {
					name = "unknown"
				}
				argsJSON := pending.argumentsJSON.String()
				if argsJSON == "" {
					argsJSON = "{}"
				}
				sendEvent(ch, events.ToolCall(ToolCall{
					ID:            pending.id,
					Name:          name,
					ArgumentsJSON: argsJSON,
					Arguments:     safeParseJSON(argsJSON),
				}, intPtr(idx)))
			}
		}

		if pricing, ok := a.opts.Pricing[req.Model]; ok {
			computed := ComputeCostUSDMicros(usage, &pricing)
			if computed != usage.CostUsdMicros {
				patch := PartialUsageMetrics{CostUsdMicros: int64Ptr(computed)}
				usage = MergeUsage(usage, patch)
				sendEvent(ch, events.Usage(patch))
			}
		}

		timing := TimingMetrics{
			StartedAtMs: events.StartedAtMs,
			TtftMs:      ttftMs,
			DurationMs:  events.Elapsed(),
		}
		sendEvent(ch, events.Done(finishReason, &usage, &timing))
	}()

	return ch
}
