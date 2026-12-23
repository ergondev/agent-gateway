package agentgateway

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
)

func makeTestJWT(payloadJSON string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return hdr + "." + pay + ".signature"
}

func TestOAuthGuardPrefixesAndAISGRegression(t *testing.T) {
	tokens := []struct {
		name  string
		token string
	}{
		{"anthropic_oat", "sk-ant-oat01-example-token"},
		{"anthropic_ort", "sk-ant-ort01-example-refresh"},
		{"google_ya29", "ya29.a0AfB_example_google_oauth"},
		{"oauth_prefix", "oauth_live_example"},
		{"oauth2_prefix", "oauth2_live_example"},
		{"github_gho", "gho_exampletoken123456"},
		{"github_ghu", "ghu_exampletoken123456"},
		{"aisg_oauth_pool", "aisg_live_pool_token_abc123"},
		{"aisg_uppercase", "AISG_LIVE_POOL_TOKEN_ABC123"},
		{"jwt_with_scope", makeTestJWT(`{"sub":"u1","scope":"openid email"}`)},
		{"jwt_openai_auth", makeTestJWT(`{"https://api.openai.com/auth":{"plan":"plus"}}`)},
		{"jwt_google_iss", makeTestJWT(`{"iss":"https://accounts.google.com"}`)},
	}

	for _, tc := range tokens {
		t.Run(tc.name, func(t *testing.T) {
			if !LooksLikeOAuthCredential(tc.token) {
				t.Fatalf("LooksLikeOAuthCredential(%q) = false, want true", tc.token)
			}
			err := AssertDirectHTTPAllowed(OAuthGuardInput{
				Provider: "openai",
				Model:    "gpt-4o-mini",
				AuthMode: "api_key",
				APIKey:   tc.token,
			})
			gwErr, ok := IsGatewayClientError(err)
			if !ok || gwErr.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Fatalf("expected oauth_direct_http_forbidden for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestOAuthGuardBlocksAISGTokensAcrossAllSurfaces(t *testing.T) {
	roundTrips := 0
	spyTransport := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		roundTrips++
		return sseHTTPResponse(200, "data: [DONE]\n\n"), nil
	})

	cases := []struct {
		name    string
		adapter *HttpApiAdapter
		req     InferenceRequest
	}{
		{
			name: "aisg_in_provider_apiKey",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport: spyTransport,
				Providers: map[ProviderId]HttpProviderEndpointConfig{
					ProviderOpenAI: {APIKey: "aisg_pool_secret_12345"},
				},
			}),
			req: InferenceRequest{Provider: ProviderOpenAI, Model: "gpt-4o", Prompt: "hi"},
		},
		{
			name: "aisg_in_authorization_header",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport: spyTransport,
			}),
			req: InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-4o",
				Prompt:   "hi",
				AdapterOptions: map[string]any{
					"headers": map[string]string{"Authorization": "Bearer aisg_pool_secret_12345"},
				},
			},
		},
		{
			name: "aisg_in_cookie_header",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport: spyTransport,
			}),
			req: InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-4o",
				Prompt:   "hi",
				AdapterOptions: map[string]any{
					"headers": map[string]string{"Cookie": "session=aisg_pool_secret_12345; theme=dark"},
				},
			},
		},
		{
			name: "aisg_in_proxy_authorization",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport: spyTransport,
			}),
			req: InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-4o",
				Prompt:   "hi",
				AdapterOptions: map[string]any{
					"headers": map[string]string{"Proxy-Authorization": "Bearer aisg_pool_secret_12345"},
				},
			},
		},
		{
			name: "aisg_in_url_query",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport:              spyTransport,
				AllowPerRequestBaseURL: true,
			}),
			req: InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-4o",
				Prompt:   "hi",
				AdapterOptions: map[string]any{
					"baseUrl": "https://example.test/v1?token=aisg_pool_secret_12345",
				},
			},
		},
		{
			name: "aisg_in_url_fragment",
			adapter: NewHttpApiAdapter(HttpApiAdapterOptions{
				Transport:              spyTransport,
				AllowPerRequestBaseURL: true,
			}),
			req: InferenceRequest{
				Provider: ProviderOpenAI,
				Model:    "gpt-4o",
				Prompt:   "hi",
				AdapterOptions: map[string]any{
					"baseUrl": "https://example.test/v1#aisg_pool_secret_12345",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := collectAllEvents(tc.adapter.Stream(context.Background(), tc.req))
			if len(events) != 1 || events[0].Type != EventTypeError || events[0].Error == nil {
				t.Fatalf("expected single error event, got %+v", events)
			}
			if events[0].Error.Code != ErrorCodeOAuthDirectHTTPForbidden {
				t.Fatalf("code = %q, want %q", events[0].Error.Code, ErrorCodeOAuthDirectHTTPForbidden)
			}
		})
	}

	if roundTrips != 0 {
		t.Fatalf("expected 0 HTTP round trips when OAuth guard rejects, got %d", roundTrips)
	}
}
