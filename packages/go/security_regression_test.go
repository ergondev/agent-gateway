package agentgateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type customStringType string

type trackingReadCloser struct {
	reader io.Reader
	closed atomic.Bool
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	if r.closed.Load() {
		return 0, io.EOF
	}
	return r.reader.Read(p)
}

func (r *trackingReadCloser) Close() error {
	r.closed.Store(true)
	return nil
}

type blockingReadCloser struct {
	unblock chan struct{}
	closed  atomic.Bool
}

func (b *blockingReadCloser) Read(p []byte) (int, error) {
	<-b.unblock
	return 0, io.EOF
}

func (b *blockingReadCloser) Close() error {
	if b.closed.CompareAndSwap(false, true) {
		close(b.unblock)
	}
	return nil
}

func waitForGoroutines(t *testing.T, maxAllowed int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		runtime.GC()
		if n := runtime.NumGoroutine(); n <= maxAllowed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count stayed above %d (got %d)", maxAllowed, runtime.NumGoroutine())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// H1, L1, L3, L4: OAuth guard bypass hardening.
func TestSecurityH1OAuthGuardHardening(t *testing.T) {
	t.Run("blocks_url_query_path_userinfo_and_malformed_queries", func(t *testing.T) {
		blockedURLs := []string{
			"https://api.example.com/v1?x=1;key=aisg_live_pool_token",
			"https://api.example.com/v1?key=aisg_live_pool_token%zz",
			"https://api.example.com/v1?aisg_live_pool_token",
			"https://api.example.com/v1?access_token=opaque_token_value",
			"https://api.example.com/v1?key=%22aisg_live_pool_token%22",
			"https://api.example.com/v1?key=user:aisg_live_pool_token",
			"https://api.example.com/v1?x=1;y=2",
			"https://api.example.com/v1?x=%zz",
			"https://api.example.com/aisg_live_pool_token/v1/chat",
			"https://api.example.com/aisg_%6cive_pool_token/v1/chat",
			"https://user:aisg_%6cive_pool_token@api.example.com/v1",
			"https://api.example.com/v1?auth=Bearer%20aisg_live_pool_token",
			"https://api.example.com/v1?tok=ghs_1234567890abcdef",
			"https://api.example.com/v1?tok=ghr_1234567890abcdef",
			"https://api.example.com/v1?tok=1//0refreshTokenValue",
		}
		for _, rawURL := range blockedURLs {
			err := AssertDirectHTTPAllowed(OAuthGuardInput{
				Provider: string(ProviderOpenAI),
				Model:    "gpt-5",
				BaseURL:  rawURL,
			})
			gwErr, ok := IsGatewayClientError(err)
			if !ok || gwErr.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Errorf("URL %q: expected oauth_direct_http_forbidden, got %v", rawURL, err)
			}
		}
	})

	t.Run("blocks_encoded_delimited_basic_and_new_prefix_headers_and_keys", func(t *testing.T) {
		basicAISG := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:aisg_live_secret_token"))
		basicYA29 := "Basic " + base64.StdEncoding.EncodeToString([]byte("ya29.a0ARrdaM_secret:pass"))
		basicGHS := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghs_secret_token"))
		basicGHR := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:ghr_refresh_token"))
		basicGoogleRefresh := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:1//0google_refresh_token"))

		headerVectors := []map[string]string{
			{"Authorization": basicAISG},
			{"Authorization": basicYA29},
			{"Authorization": basicGHS},
			{"Authorization": basicGHR},
			{"Authorization": basicGoogleRefresh},
			{"Cookie": `session={"token":"aisg_live_pool_token"}`},
			{"X-Auth": "Bearer%20aisg_live_pool_token"},
			{"X-Auth": "Bearer:aisg_live_pool_token"},
			{"Authorization": `Token token="aisg_live_pool_token"`},
			{"Authorization": "Bearer ghs_installation_token_123"},
			{"Authorization": "Bearer ghr_refresh_token_123"},
			{"Authorization": "Bearer 1//0google_refresh_token"},
		}
		for _, headers := range headerVectors {
			err := AssertDirectHTTPAllowed(OAuthGuardInput{
				Provider: string(ProviderOpenAI),
				Model:    "gpt-5",
				Headers:  headers,
			})
			gwErr, ok := IsGatewayClientError(err)
			if !ok || gwErr.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Errorf("headers %v: expected oauth_direct_http_forbidden, got %v", headers, err)
			}
		}

		apiKeys := []string{
			`"aisg_live_pool_token"`,
			"ghs_installation_token_123",
			"ghr_refresh_token_123",
			"1//0google_refresh_token",
			basicAISG,
		}
		for _, key := range apiKeys {
			err := AssertDirectHTTPAllowed(OAuthGuardInput{
				Provider: string(ProviderOpenAI),
				Model:    "gpt-5",
				APIKey:   key,
			})
			gwErr, ok := IsGatewayClientError(err)
			if !ok || gwErr.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Errorf("APIKey %q: expected oauth_direct_http_forbidden, got %v", key, err)
			}
		}
	})

	t.Run("enforces_allowlist_for_named_types_and_aliases_in_adapter_options", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		}))
		defer srv.Close()

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: srv.URL,
			DefaultAPIKey:  "sk-valid-key",
		})

		blockedOpts := []map[string]any{
			{"credentialType": "oauth"},
			{"credentialType": customStringType("oauth")},
			{"credential_type": customStringType("oauth_token")},
			{"credentialType": "oauth-2.0"},
			{"credentialType": 123},
			{"authMode": AuthMode("oauth")},
			{"authMode": customStringType("oauth2")},
			{"auth_mode": "cli"},
			{"authMode": "sdk"},
			{"authMode": true},
		}
		for _, opts := range blockedOpts {
			events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
				Provider:       ProviderOpenAI,
				Model:          "gpt-5",
				Prompt:         "hi",
				AdapterOptions: opts,
			}))
			last := events[len(events)-1]
			if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Errorf("adapterOptions %#v: expected oauth_direct_http_forbidden, got %+v", opts, last)
			}
		}
		if hits.Load() != 0 {
			t.Fatalf("blocked adapterOptions reached upstream server (%d hits)", hits.Load())
		}

		allowedOpts := []map[string]any{
			{"credentialType": customStringType("api_key"), "authMode": customStringType("api_key")},
			{"credential_type": "none", "auth_mode": "local"},
		}
		for _, opts := range allowedOpts {
			resp, err := CollectInferenceResponse(context.Background(), InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-5",
				Prompt:   "hi",
			}, adapter.Stream(context.Background(), InferenceRequest{
				Provider:       ProviderOpenAI,
				Model:          "gpt-5",
				Prompt:         "hi",
				AdapterOptions: opts,
			}), nil)
			if err != nil {
				t.Errorf("adapterOptions %#v: expected success, got %v", opts, err)
			} else if resp.Text != "ok" {
				t.Errorf("adapterOptions %#v: got text %q, want ok", opts, resp.Text)
			}
		}
	})
}

// H2: Cross-origin or unconfigured base URL drops all configured headers.
func TestSecurityH2CrossOriginDropsAllConfiguredHeaders(t *testing.T) {
	var seenAuth, seenDefault, seenProvider, seenCookie, seenPerReq string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenDefault = r.Header.Get("X-Default-Secret")
		seenProvider = r.Header.Get("X-Provider-Secret")
		seenCookie = r.Header.Get("Cookie")
		seenPerReq = r.Header.Get("X-Per-Request")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer targetSrv.Close()

	t.Run("cross_origin_drops_default_and_provider_headers_and_key", func(t *testing.T) {
		seenAuth, seenDefault, seenProvider, seenCookie, seenPerReq = "", "", "", "", ""
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			AllowPerRequestBaseURL: true,
			DefaultAPIKey:          "sk-default-secret",
			DefaultHeaders: map[string]string{
				"X-Default-Secret": "default-secret-val",
				"Cookie":           "sid=configured-cookie",
			},
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {
					BaseURL: "https://configured.example.com/v1",
					APIKey:  "sk-provider-secret",
					Headers: map[string]string{
						"X-Provider-Secret": "provider-secret-val",
					},
				},
			},
		})

		_, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
		}, adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
			AdapterOptions: map[string]any{
				"baseUrl": targetSrv.URL,
				"headers": map[string]string{"X-Per-Request": "keep-me"},
			},
		}), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if seenAuth != "" || seenDefault != "" || seenProvider != "" || seenCookie != "" {
			t.Fatalf("leaked configured headers across origin: auth=%q default=%q provider=%q cookie=%q",
				seenAuth, seenDefault, seenProvider, seenCookie)
		}
		if seenPerReq != "keep-me" {
			t.Fatalf("expected per-request header keep-me, got %q", seenPerReq)
		}
	})

	t.Run("no_configured_base_url_drops_default_headers_and_key", func(t *testing.T) {
		seenAuth, seenDefault, seenProvider, seenCookie, seenPerReq = "", "", "", "", ""
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			AllowPerRequestBaseURL: true,
			DefaultAPIKey:          "sk-default-secret",
			DefaultHeaders: map[string]string{
				"X-Default-Secret": "default-secret-val",
			},
		})

		_, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderLocal,
			Model:    "custom-1",
			Prompt:   "hi",
		}, adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderLocal,
			Model:    "custom-1",
			Prompt:   "hi",
			AdapterOptions: map[string]any{
				"baseUrl": targetSrv.URL,
				"headers": map[string]string{"X-Per-Request": "only-this"},
			},
		}), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if seenAuth != "" || seenDefault != "" {
			t.Fatalf("leaked default auth/header without configured baseUrl: auth=%q default=%q", seenAuth, seenDefault)
		}
		if seenPerReq != "only-this" {
			t.Fatalf("expected per-request header only-this, got %q", seenPerReq)
		}
	})

	t.Run("same_origin_retains_configured_headers_and_key", func(t *testing.T) {
		seenAuth, seenDefault, seenProvider, seenCookie, seenPerReq = "", "", "", "", ""
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			AllowPerRequestBaseURL: true,
			DefaultHeaders: map[string]string{
				"X-Default-Secret": "default-ok",
			},
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {
					BaseURL: targetSrv.URL + "/v1",
					APIKey:  "sk-same-origin",
					Headers: map[string]string{
						"X-Provider-Secret": "provider-ok",
					},
				},
			},
		})

		_, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
		}, adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
			AdapterOptions: map[string]any{
				"baseUrl": targetSrv.URL + "/v2",
				"headers": map[string]string{"X-Per-Request": "also-ok"},
			},
		}), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if seenAuth != "Bearer sk-same-origin" || seenDefault != "default-ok" || seenProvider != "provider-ok" || seenPerReq != "also-ok" {
			t.Fatalf("expected same-origin headers retained, got auth=%q default=%q provider=%q perReq=%q",
				seenAuth, seenDefault, seenProvider, seenPerReq)
		}
	})
}

// M1: Metadata SSRF bypass hardening + custom transport + dialer Control check.
func TestSecurityM1MetadataSSRFHardening(t *testing.T) {
	blockedURLs := []string{
		"http://169.254.169.254/latest",
		"http://169.254.169.254./latest",
		"http://[::ffff:169.254.169.254]/latest",
		"http://[::ffff:a9fe:a9fe]/latest",
		"http://[fd00:ec2:0:0::254]/latest",
		"http://[fd00:ec2::254]/latest",
		"http://metadata.google.internal/computeMetadata",
		"http://metadata.google.internal./computeMetadata",
		"http://metadata/latest",
		"http://instance-data/latest",
		"http://2852039166/latest",
		"http://0xa9fea9fe/latest",
		"http://0251.0376.0251.0376/latest",
		"http://169.254.43518/latest",
		"http://169.254.170.23/v2/credentials",
		"http://100.100.100.200/latest",
		"http://192.0.0.192/opc/v2",
	}

	var customHits atomic.Int32
	adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
		AllowPerRequestBaseURL: true,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			customHits.Add(1)
			return nil, errors.New("should never reach custom transport")
		}),
	})

	for _, rawURL := range blockedURLs {
		events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
			AdapterOptions: map[string]any{
				"baseUrl": rawURL,
			},
		}))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeInvalidRequest {
			t.Errorf("URL %q: expected invalid_request, got %+v", rawURL, last)
		}
	}
	if customHits.Load() != 0 {
		t.Fatalf("blocked metadata URLs reached custom transport (%d hits)", customHits.Load())
	}

	// Verify metadataHostGuardTransport blocks direct requests through custom Transport.
	guarded := &metadataHostGuardTransport{
		base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			customHits.Add(1)
			return nil, errors.New("should not execute")
		}),
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://metadata.google.internal./v1", nil)
	if _, err := guarded.RoundTrip(req); err == nil {
		t.Fatalf("metadataHostGuardTransport allowed metadata.google.internal.")
	}
	if customHits.Load() != 0 {
		t.Fatalf("metadataHostGuardTransport invoked inner transport")
	}

	// Verify net.Dialer.Control blocks resolved metadata IPs at dial time.
	tr := defaultMetadataGuardedTransport
	dialTargets := []string{
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fd00:ec2::254]:80",
		"100.100.100.200:80",
	}
	for _, addr := range dialTargets {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := tr.DialContext(ctx, "tcp", addr)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "Blocked connection to cloud metadata IP") {
			t.Errorf("DialContext(%q): expected Blocked connection to cloud metadata IP error, got %v", addr, err)
		}
	}
}

// M2: DefaultAPIKey must not be sent to unconfigured vendors.
func TestSecurityM2DefaultAPIKeyScope(t *testing.T) {
	t.Run("does_not_send_default_api_key_to_unconfigured_vendor", func(t *testing.T) {
		var seenAuth string
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultAPIKey: "sk-openai-only-secret",
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				seenAuth = req.Header.Get("Authorization")
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       io.NopCloser(strings.NewReader("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")),
				}, nil
			}),
		})

		_, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderSubq,
			Model:    "subq-1",
			Prompt:   "hi",
		}, adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderSubq,
			Model:    "subq-1",
			Prompt:   "hi",
		}), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if seenAuth != "" {
			t.Fatalf("DefaultAPIKey leaked to unconfigured vendor ProviderSubq: Authorization=%q", seenAuth)
		}
	})

	t.Run("sends_default_api_key_for_default_base_url_and_configured_provider", func(t *testing.T) {
		var seenAuths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenAuths = append(seenAuths, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		}))
		defer srv.Close()

		// 1. DefaultBaseURL
		adapterDefault := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: srv.URL,
			DefaultAPIKey:  "sk-default-ok",
		})
		if _, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI, Model: "gpt-5", Prompt: "hi",
		}, adapterDefault.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI, Model: "gpt-5", Prompt: "hi",
		}), nil); err != nil {
			t.Fatalf("defaultBaseURL request failed: %v", err)
		}

		// 2. Explicitly configured provider entry inheriting DefaultAPIKey
		adapterConfigured := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultAPIKey: "sk-configured-ok",
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderSubq: {BaseURL: srv.URL},
			},
		})
		if _, err := CollectInferenceResponse(context.Background(), InferenceRequest{
			Provider: ProviderSubq, Model: "subq-1", Prompt: "hi",
		}, adapterConfigured.Stream(context.Background(), InferenceRequest{
			Provider: ProviderSubq, Model: "subq-1", Prompt: "hi",
		}), nil); err != nil {
			t.Fatalf("configured provider request failed: %v", err)
		}

		if len(seenAuths) != 2 || seenAuths[0] != "Bearer sk-default-ok" || seenAuths[1] != "Bearer sk-configured-ok" {
			t.Fatalf("unexpected Authorization headers: %v", seenAuths)
		}
	})
}

// M3: Redact before truncating, register stripped header/basic/query secrets, match JSON & xai-.
func TestSecurityM3ErrorBodyAndSecretRedaction(t *testing.T) {
	t.Run("redacts_before_truncating_and_strips_bearer_and_basic_schemes", func(t *testing.T) {
		bearerSecret := "CUSTOM_BEARER_SECRET_9876543210"
		basicPass := "CUSTOM_BASIC_PASS_1234567890"
		basicHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("svcuser:"+basicPass))

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			// Place secrets around byte 490 so truncating before redaction would leave a raw prefix exposed.
			_, _ = io.WriteString(w, strings.Repeat("x", 485)+bearerSecret+" "+basicPass)
		}))
		defer srv.Close()

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: srv.URL,
			DefaultHeaders: map[string]string{
				"Authorization": "Bearer " + bearerSecret,
				"X-Proxy-Auth":  basicHeader,
			},
		})
		events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
		}))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil {
			t.Fatalf("expected error event, got %+v", last)
		}
		if strings.Contains(last.Error.Message, "CUSTOM_BEARER_SECRET") || strings.Contains(last.Error.Message, "CUSTOM_BASIC_PASS") {
			t.Fatalf("secret leaked in truncated HTTP error message: %q", last.Error.Message)
		}
		if !strings.Contains(last.Error.Message, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] marker in error message, got %q", last.Error.Message)
		}
	})

	t.Run("redacts_url_query_secrets_on_transport_errors", func(t *testing.T) {
		querySecret := "CUSTOM_QUERY_TOKEN_ABC999"
		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: "https://api.example.com/v1?api_key=" + querySecret,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("dial failed for %s", req.URL.String())
			}),
		})
		events := collectAllEvents(adapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
		}))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil {
			t.Fatalf("expected error event, got %+v", last)
		}
		if strings.Contains(last.Error.Message, querySecret) {
			t.Fatalf("URL query secret leaked in error message: %q", last.Error.Message)
		}
	})

	t.Run("redacts_basic_auth_json_keys_and_xai_tokens_without_false_positives", func(t *testing.T) {
		in := `Authorization: Basic dXNlcjpzZWNyZXQ= {"x-api-key":"my-json-secret","authorization":"Bearer abc"} key=xai-9876543210abcdef123456 tok=ghr_9876543210abcdef123456`
		out := RedactSecrets(in)
		for _, leaked := range []string{"dXNlcjpzZWNyZXQ=", "my-json-secret", "xai-9876543210", "ghr_9876543210"} {
			if strings.Contains(out, leaked) {
				t.Errorf("RedactSecrets leaked %q in %q", leaked, out)
			}
		}

		// Plain English error text must remain intact for error classification.
		msg := RedactSecrets("Basic authentication failed")
		if msg != "Basic authentication failed" {
			t.Errorf("RedactSecrets mangled plain text: got %q", msg)
		}
	})
}

// M4: CLI opts.Env secret values are redacted across all CLI error paths.
func TestSecurityM4CLIEnvRedaction(t *testing.T) {
	secret := "MY_CUSTOM_CLI_ENV_SECRET_424242"
	cases := []struct {
		name    string
		mode    string
		adapter func(env map[string]string) GatewayAdapter
		req     InferenceRequest
	}{
		{
			name: "stderr_exit_error",
			mode: "stderr-secret",
			adapter: func(env map[string]string) GatewayAdapter {
				return NewGrokCLIAdapter(GrokCLIAdapterOptions{
					CommandFactory: helperCommandFactory("stderr-secret"),
					Env:            env,
				})
			},
			req: InferenceRequest{Provider: ProviderGrok, Model: "grok-3", Prompt: "hi"},
		},
		{
			name: "codex_turn_failed",
			mode: "turn-failed-secret",
			adapter: func(env map[string]string) GatewayAdapter {
				return NewCodexCLIAdapter(CodexCLIAdapterOptions{
					CommandFactory: helperCommandFactory("turn-failed-secret"),
					Env:            env,
				})
			},
			req: InferenceRequest{Provider: ProviderCodex, Model: "gpt-5.3-codex", Prompt: "hi"},
		},
		{
			name: "claude_result_is_error",
			mode: "result-error-secret",
			adapter: func(env map[string]string) GatewayAdapter {
				return NewClaudeCLIAdapter(ClaudeCLIAdapterOptions{
					CommandFactory: helperCommandFactory("result-error-secret"),
					Env:            env,
				})
			},
			req: InferenceRequest{Provider: ProviderClaude, Model: "claude-sonnet-4-5", Prompt: "hi"},
		},
		{
			name: "generic_error_event",
			mode: "error-event-secret",
			adapter: func(env map[string]string) GatewayAdapter {
				return NewAgyCLIAdapter(AgyCLIAdapterOptions{
					CommandFactory: helperCommandFactory("error-event-secret"),
					Env:            env,
				})
			},
			req: InferenceRequest{Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := helperEnv(tc.mode, map[string]string{"CUSTOM_SECRET_ENV": secret})
			events := collectAllEvents(tc.adapter(env).Stream(context.Background(), tc.req))
			last := events[len(events)-1]
			if last.Type != EventTypeError || last.Error == nil {
				t.Fatalf("expected error event, got %+v", last)
			}
			if strings.Contains(last.Error.Message, secret) {
				t.Fatalf("CLI env secret leaked in error message: %q", last.Error.Message)
			}
			if !strings.Contains(last.Error.Message, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] in error message, got %q", last.Error.Message)
			}
		})
	}
}

// M5: Cancelled HTTP and CLI streams do not leak goroutines and close response bodies.
func TestSecurityM5CancellationNoGoroutineLeakAndClosesBody(t *testing.T) {
	t.Run("http_stream_cancel_closes_body_and_does_not_leak", func(t *testing.T) {
		runtime.GC()
		baseline := runtime.NumGoroutine()

		var bodiesMu sync.Mutex
		var bodies []*trackingReadCloser
		var ssePayload bytes.Buffer
		for i := 0; i < 200; i++ {
			fmt.Fprintf(&ssePayload, "data: {\"choices\":[{\"delta\":{\"content\":\"c%d\"}}]}\n\n", i)
		}

		adapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: "https://api.example.com/v1",
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				body := &trackingReadCloser{reader: bytes.NewReader(ssePayload.Bytes())}
				bodiesMu.Lock()
				bodies = append(bodies, body)
				bodiesMu.Unlock()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       body,
				}, nil
			}),
		})

		for i := 0; i < 15; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			ch := adapter.Stream(ctx, InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-5",
				Prompt:   "hi",
			})
			// Read only the first event, then cancel and abandon the channel.
			<-ch
			cancel()
		}

		waitForGoroutines(t, baseline+2, 3*time.Second)
		bodiesMu.Lock()
		defer bodiesMu.Unlock()
		for i, body := range bodies {
			if !body.closed.Load() {
				t.Errorf("response body %d was not closed after cancellation", i)
			}
		}

		// Also verify a body blocked mid-Read is unblocked and closed on context cancel.
		blocked := &blockingReadCloser{unblock: make(chan struct{})}
		blockingAdapter := NewHttpApiAdapter(HttpApiAdapterOptions{
			DefaultBaseURL: "https://api.example.com/v1",
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body:       blocked,
				}, nil
			}),
		})
		ctx, cancel := context.WithCancel(context.Background())
		ch := blockingAdapter.Stream(ctx, InferenceRequest{
			Provider: ProviderOpenAI,
			Model:    "gpt-5",
			Prompt:   "hi",
		})
		<-ch
		cancel()
		waitForGoroutines(t, baseline+2, 3*time.Second)
		if !blocked.closed.Load() {
			t.Fatalf("blocked response body was not closed on context cancellation")
		}
	})

	t.Run("cli_stream_cancel_does_not_leak_when_consumer_abandons_channel", func(t *testing.T) {
		runtime.GC()
		baseline := runtime.NumGoroutine()

		adapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("flood-deltas"),
			Env:            helperEnv("flood-deltas", nil),
			KillGraceMs:    100,
		})

		for i := 0; i < 5; i++ {
			ctx, cancel := context.WithCancel(context.Background())
			ch := adapter.Stream(ctx, InferenceRequest{
				Provider: ProviderAgy,
				Model:    "gemini-3-pro",
				Prompt:   "hi",
			})
			<-ch
			cancel()
		}

		waitForGoroutines(t, baseline+2, 5*time.Second)
	})
}

// L2: CLI ReasoningEffort allowlist validation across all four adapters.
func TestSecurityL2CLIReasoningEffortAllowlist(t *testing.T) {
	agy := NewAgyCLIAdapter(AgyCLIAdapterOptions{})
	grok := NewGrokCLIAdapter(GrokCLIAdapterOptions{})
	claude := NewClaudeCLIAdapter(ClaudeCLIAdapterOptions{})
	codex := NewCodexCLIAdapter(CodexCLIAdapterOptions{})

	badEfforts := []ReasoningEffort{
		"--dangerously-skip-permissions",
		"-x",
		"high\n--evil",
		"ultra",
		"HIGH",
	}
	for _, effort := range badEfforts {
		for _, tc := range []struct {
			name    string
			build   func(InferenceRequest) ([]string, error)
			stream  func(context.Context, InferenceRequest) <-chan StreamEvent
			req     InferenceRequest
		}{
			{"agy", agy.BuildArgs, agy.Stream, InferenceRequest{Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi", ReasoningEffort: effort}},
			{"grok", grok.BuildArgs, grok.Stream, InferenceRequest{Provider: ProviderGrok, Model: "grok-3", Prompt: "hi", ReasoningEffort: effort}},
			{"claude", claude.BuildArgs, claude.Stream, InferenceRequest{Provider: ProviderClaude, Model: "claude-sonnet-4-5", Prompt: "hi", ReasoningEffort: effort}},
			{"codex", codex.BuildArgs, codex.Stream, InferenceRequest{Provider: ProviderCodex, Model: "gpt-5.3-codex", Prompt: "hi", ReasoningEffort: effort}},
		} {
			_, err := tc.build(tc.req)
			gwErr, ok := IsGatewayClientError(err)
			if !ok || gwErr.Code != ErrorCodeInvalidRequest {
				t.Errorf("%s BuildArgs(%q): expected invalid_request, got %v", tc.name, effort, err)
			}
			events := collectAllEvents(tc.stream(context.Background(), tc.req))
			last := events[len(events)-1]
			if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeInvalidRequest {
				t.Errorf("%s Stream(%q): expected invalid_request event, got %+v", tc.name, effort, last)
			}
		}
	}

	validEfforts := []ReasoningEffort{
		ReasoningEffortNone,
		ReasoningEffortLow,
		ReasoningEffortMedium,
		ReasoningEffortHigh,
		ReasoningEffortXHigh,
	}
	for _, effort := range validEfforts {
		if _, err := agy.BuildArgs(InferenceRequest{Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi", ReasoningEffort: effort}); err != nil {
			t.Errorf("agy rejected valid effort %q: %v", effort, err)
		}
		if _, err := grok.BuildArgs(InferenceRequest{Provider: ProviderGrok, Model: "grok-3", Prompt: "hi", ReasoningEffort: effort}); err != nil {
			t.Errorf("grok rejected valid effort %q: %v", effort, err)
		}
		if _, err := claude.BuildArgs(InferenceRequest{Provider: ProviderClaude, Model: "claude-sonnet-4-5", Prompt: "hi", ReasoningEffort: effort}); err != nil {
			t.Errorf("claude rejected valid effort %q: %v", effort, err)
		}
		if _, err := codex.BuildArgs(InferenceRequest{Provider: ProviderCodex, Model: "gpt-5.3-codex", Prompt: "hi", ReasoningEffort: effort}); err != nil {
			t.Errorf("codex rejected valid effort %q: %v", effort, err)
		}
	}
}

// L5: NormalizeError must not retain unredacted raw URL errors in Cause.
func TestSecurityL5NormalizeErrorCauseRedaction(t *testing.T) {
	secret := "SUPER_SECRET_URL_TOKEN_999"
	rawURL := "https://user:" + secret + "@api.example.com/v1?api_key=" + secret

	cases := []struct {
		name         string
		err          error
		wantCode     GatewayErrorCode
		checkWrapped func(error) bool
	}{
		{
			name:         "url_error_canceled",
			err:          &url.Error{Op: "Post", URL: rawURL, Err: context.Canceled},
			wantCode:     ErrorCodeCancelled,
			checkWrapped: func(e error) bool { return errors.Is(e, context.Canceled) },
		},
		{
			name:         "url_error_deadline",
			err:          &url.Error{Op: "Post", URL: rawURL, Err: context.DeadlineExceeded},
			wantCode:     ErrorCodeTimeout,
			checkWrapped: func(e error) bool { return errors.Is(e, context.DeadlineExceeded) },
		},
		{
			name:         "abort_error_with_secret",
			err:          &AbortError{Message: "aborted request to " + rawURL},
			wantCode:     ErrorCodeCancelled,
			checkWrapped: func(e error) bool { var ae *AbortError; return errors.As(e, &ae) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gwErr := NormalizeError(tc.err, NormalizeErrorOptions{
				Provider: string(ProviderOpenAI),
				Model:    "gpt-5",
				Secrets:  []string{secret},
			})
			if gwErr.Code != tc.wantCode {
				t.Fatalf("got code %q, want %q", gwErr.Code, tc.wantCode)
			}
			if strings.Contains(gwErr.Message, secret) {
				t.Fatalf("Message leaked secret: %q", gwErr.Message)
			}
			if gwErr.Cause != nil && strings.Contains(gwErr.Cause.Error(), secret) {
				t.Fatalf("Cause leaked unredacted secret: %q", gwErr.Cause.Error())
			}
			if !tc.checkWrapped(gwErr) {
				t.Fatalf("expected sentinel/type unwrap to match for %s (cause=%v)", tc.name, gwErr.Cause)
			}
		})
	}
}
