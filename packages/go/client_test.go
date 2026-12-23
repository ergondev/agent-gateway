package agentgateway

import (
	"context"
	"net/http"
	"testing"
)

func TestClientRoutingMetadataAndIterator(t *testing.T) {
	client := NewClient(ClientConfig{
		DefaultMetadata: &RequestMetadata{
			Project: "agent-gateway",
			Tags:    map[string]string{"env": "test"},
		},
		HTTP: &HttpApiAdapterOptions{
			Providers: map[ProviderId]HttpProviderEndpointConfig{
				ProviderOpenAI: {APIKey: "sk-proj-paid-key"},
			},
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return sseHTTPResponse(200, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), nil
			}),
		},
	})

	// Reject authMode: "oauth" at client level
	_, err := client.ResolveAdapter(InferenceRequest{
		Provider: ProviderOpenAI,
		Model:    "gpt-4o-mini",
		Prompt:   "hi",
		AuthMode: AuthMode("oauth"),
	})
	if gwErr, ok := IsGatewayClientError(err); !ok || gwErr.Code != ErrorCodeOAuthDirectHTTPForbidden {
		t.Fatalf("expected oauth_direct_http_forbidden, got %v", err)
	}

	// Stream + EventIterator
	stream, err := client.Stream(context.Background(), InferenceRequest{
		Provider: ProviderOpenAI,
		Model:    "gpt-4o-mini",
		Prompt:   "hi",
		Metadata: &RequestMetadata{RequestID: "req-1"},
	})
	if err != nil {
		t.Fatalf("Stream failed: %v", err)
	}
	it := NewEventIterator(stream)
	sawText := false
	for it.Next() {
		if it.Event().Type == EventTypeTextDelta && it.Event().Delta == "ok" {
			sawText = true
		}
	}
	if it.Err() != nil {
		t.Fatalf("iterator error: %v", it.Err())
	}
	if !sawText {
		t.Fatal("expected text_delta 'ok'")
	}

	// Generate
	resp, err := client.Generate(context.Background(), InferenceRequest{
		Provider: ProviderOpenAI,
		Model:    "gpt-4o-mini",
		Prompt:   "hi",
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if resp.Text != "ok" || resp.FinishReason != FinishReasonStop {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
