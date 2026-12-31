package agentgateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func sseHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func collectAllEvents(ch <-chan StreamEvent) []StreamEvent {
	var out []StreamEvent
	for ev := range ch {
		out = append(out, ev)
	}
	return out
}

func TestHttpApiAdapterOpenAIStreamAndPricing(t *testing.T) {
	now := int64(1_700_000_000_000)
	clock := func() int64 {
		v := now
		now += 10
		return v
	}

	sseBody := strings.Join([]string{
		`data: {"choices":[{"delta":{"reasoning_content":"Think..."}}]}`,
		``,
		`data: {"choices":[{"delta":{"content":"Hello "}}]}`,
		``,
		`data: {"choices":[{"delta":{"content":"world"}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"lookup","arguments":"{\"q\":"}}]}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"go\"}"}}]},"finish_reason":"tool_calls"}]}`,
		``,
		`data: {"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":500,"completion_tokens_details":{"reasoning_tokens":100},"prompt_tokens_details":{"cached_tokens":200}}}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	var capturedAuth string
	var capturedURL string
	adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
		Clock: clock,
		Providers: map[ProviderId]HttpProviderEndpointConfig{
			ProviderOpenAI: {APIKey: "sk-proj-paid-key"},
		},
		Pricing: map[string]ModelPricing{
			"gpt-4o-mini": {
				InputPerMillionUSD:  1.0,
				OutputPerMillionUSD: 2.0,
			},
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			capturedAuth = r.Header.Get("Authorization")
			capturedURL = r.URL.String()
			return sseHTTPResponse(200, sseBody), nil
		}),
	})

	req := InferenceRequest{
		Provider: ProviderOpenAI,
		Model:    "gpt-4o-mini",
		Prompt:   "Say hi",
	}
	resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), clock)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if capturedAuth != "Bearer sk-proj-paid-key" {
		t.Errorf("Authorization = %q, want Bearer sk-proj-paid-key", capturedAuth)
	}
	if capturedURL != "https://api.openai.com/v1/chat/completions" {
		t.Errorf("URL = %q", capturedURL)
	}
	if resp.Thinking != "Think..." || resp.Text != "Hello world" {
		t.Errorf("unexpected text/thinking: %q / %q", resp.Text, resp.Thinking)
	}
	if resp.FinishReason != FinishReasonToolCalls {
		t.Errorf("finishReason = %q, want tool_calls", resp.FinishReason)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != "call_1" || resp.ToolCalls[0].Name != "lookup" {
		t.Fatalf("unexpected toolCalls: %+v", resp.ToolCalls)
	}
	if resp.Usage.InputTokens != 1000 || resp.Usage.OutputTokens != 500 || resp.Usage.ReasoningTokens != 100 || resp.Usage.CacheReadTokens != 200 {
		t.Errorf("unexpected usage: %+v", resp.Usage)
	}
	// 1000*1/1e6 + 500*2/1e6 + 100*2/1e6 = 0.0022 USD = 2200 micros
	if resp.Usage.CostUsdMicros != 2200 {
		t.Errorf("costUsdMicros = %d, want 2200", resp.Usage.CostUsdMicros)
	}
	if resp.Timing.TtftMs == nil || *resp.Timing.TtftMs <= 0 {
		t.Errorf("expected positive ttftMs, got %v", resp.Timing.TtftMs)
	}
}

func TestHttpApiAdapterAnthropicAndGeminiDialects(t *testing.T) {
	t.Run("anthropic", func(t *testing.T) {
		sseBody := strings.Join([]string{
			`event: message_start`,
			`data: {"type":"message_start","message":{"usage":{"input_tokens":40,"cache_read_input_tokens":10,"cache_creation_input_tokens":5}}}`,
			``,
			`event: content_block_delta`,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Plan."}}`,
			``,
			`event: content_block_delta`,
			`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Done."}}`,
			``,
			`event: message_delta`,
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}`,
			``,
		}, "\n")

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderAnthropic: {APIKey: "sk-ant-api03-paid-key"},
			},
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("x-api-key") != "sk-ant-api03-paid-key" {
					t.Errorf("missing x-api-key header")
				}
				return sseHTTPResponse(200, sseBody), nil
			}),
		})

		req := InferenceRequest{Provider: ProviderAnthropic, Model: "claude-sonnet-4-5", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Thinking != "Plan." || resp.Text != "Done." || resp.Usage.InputTokens != 40 || resp.Usage.OutputTokens != 12 {
			t.Fatalf("unexpected anthropic response: %+v", resp)
		}
	})

	t.Run("gemini", func(t *testing.T) {
		sseBody := strings.Join([]string{
			`data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"Hmm"},{"text":"Answer"}]}}]}`,
			``,
			`data: {"candidates":[{"content":{"parts":[{"functionCall":{"id":"g1","name":"search","args":{"q":"test"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":20,"candidatesTokenCount":8,"thoughtsTokenCount":3,"cachedContentTokenCount":4}}`,
			``,
		}, "\n")

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderGemini: {APIKey: "AIzaSyPaidKeyExample123456"},
			},
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("x-goog-api-key") != "AIzaSyPaidKeyExample123456" {
					t.Errorf("missing x-goog-api-key header")
				}
				return sseHTTPResponse(200, sseBody), nil
			}),
		})

		req := InferenceRequest{Provider: ProviderGemini, Model: "gemini-2.5-pro", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Thinking != "Hmm" || resp.Text != "Answer" || len(resp.ToolCalls) != 1 || resp.Usage.ReasoningTokens != 3 {
			t.Fatalf("unexpected gemini response: %+v", resp)
		}
	})
}

func TestHttpApiSecurityHardening(t *testing.T) {
	t.Run("blocks_credentialType_override_when_provider_oauth", func(t *testing.T) {
		called := false
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				called = true
				return sseHTTPResponse(200, "data: [DONE]\n\n"), nil
			}),
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderXAI: {APIKey: "opaque-oauth-token", CredentialType: "oauth"},
			},
		})
		events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider:       ProviderXAI,
			Model:          "grok-3",
			Prompt:         "hi",
			AdapterOptions: map[string]any{"credentialType": "api_key"},
		}))
		if called {
			t.Fatal("expected zero HTTP calls")
		}
		if len(events) != 1 || events[0].Type != EventTypeError || events[0].Error.Code != ErrorCodeOAuthDirectHTTPForbidden {
			t.Fatalf("expected oauth_direct_http_forbidden, got %+v", events)
		}
	})

	t.Run("blocks_per_request_baseUrl_by_default_and_metadata_hosts_and_cross_origin_key", func(t *testing.T) {
		var forwardedAuth string
		calls := 0
		spy := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			forwardedAuth = r.Header.Get("Authorization")
			return sseHTTPResponse(200, "data: [DONE]\n\n"), nil
		})

		// Disabled by default
		disabled := NewHttpApiAdapter(HttpApiAdapterOptions{
			Transport: spy,
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {APIKey: "sk-proj-configured-secret"},
			},
		})
		ev := collectAllEvents(disabled.Stream(context.Background(), InferenceRequest{
			Provider:       ProviderOpenAI,
			Model:          "gpt-4o",
			Prompt:         "hi",
			AdapterOptions: map[string]any{"baseUrl": "http://169.254.169.254"},
		}))
		if len(ev) != 1 || ev[0].Error == nil || ev[0].Error.Code != ErrorCodeInvalidRequest {
			t.Fatalf("expected invalid_request when AllowPerRequestBaseURL=false, got %+v", ev)
		}

		// Enabled: still blocks metadata hosts
		enabled := NewHttpApiAdapter(HttpApiAdapterOptions{
			Transport:              spy,
			AllowPerRequestBaseURL: true,
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {APIKey: "sk-proj-configured-secret"},
			},
		})
		ev = collectAllEvents(enabled.Stream(context.Background(), InferenceRequest{
			Provider:       ProviderOpenAI,
			Model:          "gpt-4o",
			Prompt:         "hi",
			AdapterOptions: map[string]any{"baseUrl": "http://169.254.169.254/latest/meta-data"},
		}))
		if len(ev) != 1 || ev[0].Error == nil || ev[0].Error.Code != ErrorCodeInvalidRequest {
			t.Fatalf("expected invalid_request for metadata host, got %+v", ev)
		}
		if calls != 0 {
			t.Fatalf("expected 0 calls so far, got %d", calls)
		}

		// Cross-origin override must NOT forward configured APIKey
		_ = collectAllEvents(enabled.Stream(context.Background(), InferenceRequest{
			Provider:       ProviderOpenAI,
			Model:          "gpt-4o",
			Prompt:         "hi",
			AdapterOptions: map[string]any{"baseUrl": "https://other-origin.example/v1"},
		}))
		if calls != 1 {
			t.Fatalf("expected 1 call, got %d", calls)
		}
		if forwardedAuth != "" {
			t.Fatalf("expected configured API key NOT to be forwarded cross-origin, got %q", forwardedAuth)
		}
	})

	t.Run("rejects_http_307_redirect_without_forwarding_credentials", func(t *testing.T) {
		targetHit := false
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHit = true
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}))
		defer targetSrv.Close()

		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/v1/messages", http.StatusTemporaryRedirect)
		}))
		defer redirectSrv.Close()

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderAnthropic: {
					APIKey:  "sk-ant-api03-test-key",
					BaseURL: redirectSrv.URL,
				},
			},
		})

		events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderAnthropic,
			Model:    "claude-sonnet-4-5",
			Prompt:   "hi",
		}))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil {
			t.Fatalf("expected error event, got %+v", last)
		}
		if last.Error.Code != ErrorCodeUpstreamError || last.Error.StatusCode == nil || *last.Error.StatusCode != 307 || last.Error.Retryable {
			t.Fatalf("unexpected redirect error: %+v", last.Error)
		}
		if targetHit {
			t.Fatal("redirect target must not be hit")
		}
	})

	t.Run("rejects_crlf_and_redacts_secrets_in_errors", func(t *testing.T) {
		crlfAdapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {APIKey: "sk-FAKE\nSECRET"},
			},
		})
		ev := collectAllEvents(crlfAdapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI, Model: "gpt-4o", Prompt: "hi",
		}))
		if len(ev) != 1 || ev[0].Error == nil || ev[0].Error.Code != ErrorCodeInvalidRequest {
			t.Fatalf("expected invalid_request for CR/LF key, got %+v", ev)
		}
		if strings.Contains(ev[0].Error.Message, "FAKE") || strings.Contains(ev[0].Error.Message, "SECRET") {
			t.Fatalf("CR/LF error leaked secret: %q", ev[0].Error.Message)
		}

		bodyAdapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderAnthropic: {APIKey: "sk-ant-api03-leakme1234"},
			},
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return sseHTTPResponse(401, "rejected key sk-ant-api03-leakme1234 and http://user:SUPERSECRET@host/v1"), nil
			}),
		})
		ev = collectAllEvents(bodyAdapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderAnthropic, Model: "claude-sonnet-4-5", Prompt: "hi",
		}))
		last := ev[len(ev)-1]
		if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeAuthFailed {
			t.Fatalf("expected auth_failed, got %+v", last)
		}
		if strings.Contains(last.Error.Message, "leakme1234") || strings.Contains(last.Error.Message, "SUPERSECRET") {
			t.Fatalf("error message leaked secret: %q", last.Error.Message)
		}
	})

	t.Run("bounds_sse_line_and_event_size", func(t *testing.T) {
		longLine := "data: " + strings.Repeat("a", 4096) + "\n\n"
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			MaxLineBytes: 1024,
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return sseHTTPResponse(200, longLine), nil
			}),
		})
		ev := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI, Model: "gpt-4o", Prompt: "hi",
		}))
		last := ev[len(ev)-1]
		if last.Type != EventTypeError || last.Error == nil || !strings.Contains(last.Error.Message, "exceeded maximum allowed size") {
			t.Fatalf("expected bounded SSE line error, got %+v", last)
		}
	})
}

func TestHttpApiAdapterSendsGatewayAttributionHeaders(t *testing.T) {
	isGW := true
	var captured http.Header
	adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
		Providers: map[ProviderId]HttpProviderEndpointConfig{
			ProviderLocal: {BaseURL: "http://127.0.0.1:8080/v1", IsGateway: &isGW},
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			captured = r.Header.Clone()
			return sseHTTPResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
		}),
	})
	req := InferenceRequest{
		Provider: ProviderLocal,
		Model:    "qwen2.5-coder",
		Prompt:   "hi",
		AuthMode: AuthModeLocal,
		Metadata: &RequestMetadata{
			Project:   "  ergondev/agent-gateway  ",
			Issue:     "mo-yrood0",
			Agent:     "worker-1",
			SessionID: "sess-123",
		},
	}
	resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Text != "ok" {
		t.Fatalf("text = %q, want ok", resp.Text)
	}
	if got := captured.Get("X-Gateway-Project"); got != "ergondev/agent-gateway" {
		t.Errorf("X-Gateway-Project = %q, want ergondev/agent-gateway", got)
	}
	if got := captured.Get("X-Gateway-Issue"); got != "mo-yrood0" {
		t.Errorf("X-Gateway-Issue = %q, want mo-yrood0", got)
	}
	if got := captured.Get("X-Gateway-Agent"); got != "worker-1" {
		t.Errorf("X-Gateway-Agent = %q, want worker-1", got)
	}
	if got := captured.Get("X-Gateway-Session"); got != "sess-123" {
		t.Errorf("X-Gateway-Session = %q, want sess-123", got)
	}

	for _, badProject := range []string{"bad\r\nheader", "bad\x0bheader", "has space", "non-ascii-é", strings.Repeat("a", 129)} {
		badReq := req
		badReq.Metadata = &RequestMetadata{Project: badProject}
		ev := collectAllEvents(adapter.Stream(context.Background(), badReq))
		last := ev[len(ev)-1]
		if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeInvalidRequest {
			t.Fatalf("expected invalid_request for attribution header %q, got %+v", badProject, last)
		}
	}

	// Default vendor endpoints must NOT receive x-gateway-* headers.
	vendorAdapter := NewHttpApiAdapter(HttpApiAdapterOptions{
		Providers: map[ProviderId]HttpProviderEndpointConfig{
			ProviderOpenAI:    {APIKey: "sk-test"},
			ProviderAnthropic: {APIKey: "sk-ant"},
			ProviderGemini:    {APIKey: "AIza"},
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			captured = r.Header.Clone()
			return sseHTTPResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
		}),
	})
	for _, provider := range []ProviderId{ProviderOpenAI, ProviderAnthropic, ProviderGemini} {
		captured = nil
		vreq := InferenceRequest{
			Provider: provider,
			Model:    "test-model",
			Prompt:   "hi",
			AuthMode: AuthModeAPIKey,
			Metadata: req.Metadata,
		}
		_, _ = CollectInferenceResponse(context.Background(), vreq, vendorAdapter.Stream(context.Background(), vreq), nil)
		for _, hdr := range []string{"X-Gateway-Project", "X-Gateway-Issue", "X-Gateway-Agent", "X-Gateway-Session"} {
			if got := captured.Get(hdr); got != "" {
				t.Errorf("vendor %s leaked %s=%q", provider, hdr, got)
			}
		}
	}

	// Cross-origin per-request override must NOT receive x-gateway-* headers.
	overrideAdapter := NewHttpApiAdapter(HttpApiAdapterOptions{
		AllowPerRequestBaseURL: true,
		Providers: map[ProviderId]HttpProviderEndpointConfig{
			ProviderLocal: {BaseURL: "http://127.0.0.1:8080/v1", IsGateway: &isGW},
		},
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			captured = r.Header.Clone()
			return sseHTTPResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
		}),
	})
	captured = nil
	oreq := req
	oreq.AdapterOptions = map[string]any{"baseUrl": "https://other.example.com/v1"}
	_, _ = CollectInferenceResponse(context.Background(), oreq, overrideAdapter.Stream(context.Background(), oreq), nil)
	for _, hdr := range []string{"X-Gateway-Project", "X-Gateway-Issue", "X-Gateway-Agent", "X-Gateway-Session"} {
		if got := captured.Get(hdr); got != "" {
			t.Errorf("cross-origin override leaked %s=%q", hdr, got)
		}
	}
}
