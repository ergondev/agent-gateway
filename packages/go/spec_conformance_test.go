package agentgateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func specDir(t *testing.T) string {
	t.Helper()
	return filepath.Join("..", "..", "spec")
}

func readJSONFile[T any](t *testing.T, path string) T {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return out
}

func TestSpecProvidersAndKimiExclusion(t *testing.T) {
	type requestSchema struct {
		Defs struct {
			ProviderId struct {
				Enum []string `json:"enum"`
			} `json:"ProviderId"`
		} `json:"$defs"`
	}
	schema := readJSONFile[requestSchema](t, filepath.Join(specDir(t), "schemas", "inference-request.schema.json"))
	supported := SupportedProviders()
	got := make([]string, len(supported))
	for i, p := range supported {
		got[i] = string(p)
	}
	if !reflect.DeepEqual(got, schema.Defs.ProviderId.Enum) {
		t.Fatalf("SupportedProviders() = %v, want %v", got, schema.Defs.ProviderId.Enum)
	}

	for _, retired := range []ProviderId{"kimi", "moonshot", "moonshotai", "kimi-k2"} {
		err := ValidateInferenceRequest(InferenceRequest{
			Provider: retired,
			Model:    "test-model",
			Prompt:   "hello",
		})
		gwErr, ok := IsGatewayClientError(err)
		if !ok || gwErr.Code != ErrorCodeInvalidRequest {
			t.Fatalf("expected invalid_request for retired provider %q, got %v", retired, err)
		}
	}
}

func TestSpecStreamingVectors(t *testing.T) {
	type streamingCase struct {
		ID               string            `json:"id"`
		Request          InferenceRequest  `json:"request"`
		Events           []StreamEvent     `json:"events"`
		ExpectedResponse InferenceResponse `json:"expectedResponse"`
	}
	type streamingVectors struct {
		Cases []streamingCase `json:"cases"`
	}

	vectors := readJSONFile[streamingVectors](t, filepath.Join(specDir(t), "vectors", "streaming-events.json"))
	if len(vectors.Cases) == 0 {
		t.Fatal("expected non-empty streaming-events.json cases")
	}

	for _, tc := range vectors.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			if err := ValidateInferenceRequest(tc.Request); err != nil {
				t.Fatalf("ValidateInferenceRequest failed: %v", err)
			}
			ch := make(chan StreamEvent, len(tc.Events))
			for _, ev := range tc.Events {
				ch <- ev
			}
			close(ch)

			got, err := CollectInferenceResponse(context.Background(), tc.Request, ch, nil)
			if err != nil {
				t.Fatalf("CollectInferenceResponse returned error: %v", err)
			}
			if !reflect.DeepEqual(*got, tc.ExpectedResponse) {
				gotJSON, _ := json.MarshalIndent(got, "", "  ")
				wantJSON, _ := json.MarshalIndent(tc.ExpectedResponse, "", "  ")
				t.Fatalf("collected response mismatch:\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
			}
		})
	}
}

func TestSpecErrorTaxonomyAndOAuthGuardVectors(t *testing.T) {
	type httpStatusMapping struct {
		Status    int              `json:"status"`
		Code      GatewayErrorCode `json:"code"`
		Retryable bool             `json:"retryable"`
	}
	type oauthGuardCase struct {
		ID                string           `json:"id"`
		Input             OAuthGuardInput  `json:"input"`
		Expected          string           `json:"expected"`
		ExpectedCode      GatewayErrorCode `json:"expectedCode"`
		ExpectedRetryable bool             `json:"expectedRetryable"`
	}
	type errorTaxonomyFile struct {
		RetryableDefaults  map[GatewayErrorCode]bool `json:"retryableDefaults"`
		HTTPStatusMappings []httpStatusMapping       `json:"httpStatusMappings"`
		OAuthGuardCases    []oauthGuardCase          `json:"oauthGuardCases"`
	}

	vectors := readJSONFile[errorTaxonomyFile](t, filepath.Join(specDir(t), "vectors", "error-taxonomy.json"))

	for code, expectedRetryable := range vectors.RetryableDefaults {
		err := NewGatewayClientError(code, "conformance check")
		if err.Retryable != expectedRetryable {
			t.Errorf("code %q: retryable = %v, want %v", code, err.Retryable, expectedRetryable)
		}
	}

	for _, m := range vectors.HTTPStatusMappings {
		gotCode := ClassifyHTTPStatus(m.Status)
		if gotCode != m.Code {
			t.Errorf("HTTP %d: code = %q, want %q", m.Status, gotCode, m.Code)
		}
		if gotRetryable := DefaultRetryable(gotCode); gotRetryable != m.Retryable {
			t.Errorf("HTTP %d: retryable = %v, want %v", m.Status, gotRetryable, m.Retryable)
		}
	}

	for _, gc := range vectors.OAuthGuardCases {
		t.Run(gc.ID, func(t *testing.T) {
			err := AssertDirectHTTPAllowed(gc.Input)
			if gc.Expected == "allow" {
				if err != nil {
					t.Fatalf("expected allow, got error: %v", err)
				}
				return
			}
			gwErr, ok := IsGatewayClientError(err)
			if !ok {
				t.Fatalf("expected GatewayClientError, got: %v", err)
			}
			if gwErr.Code != gc.ExpectedCode {
				t.Errorf("code = %q, want %q", gwErr.Code, gc.ExpectedCode)
			}
			if gwErr.Retryable != gc.ExpectedRetryable {
				t.Errorf("retryable = %v, want %v", gwErr.Retryable, gc.ExpectedRetryable)
			}
		})
	}
}

func TestSpecCancellationVectors(t *testing.T) {
	type expectedError struct {
		Code      GatewayErrorCode `json:"code"`
		Retryable bool             `json:"retryable"`
	}
	type nativeError struct {
		Name    string `json:"name"`
		Message string `json:"message"`
	}
	type errContext struct {
		Provider string `json:"provider"`
		Model    string `json:"model"`
	}
	type cancelCase struct {
		ID               string             `json:"id"`
		Request          *InferenceRequest  `json:"request"`
		Events           []StreamEvent      `json:"events"`
		NativeError      *nativeError       `json:"nativeError"`
		Context          *errContext        `json:"context"`
		ExpectedOutcome  string             `json:"expectedOutcome"`
		ExpectedError    *expectedError     `json:"expectedError"`
		ExpectedResponse *InferenceResponse `json:"expectedResponse"`
	}
	type cancelVectors struct {
		Cases []cancelCase `json:"cases"`
	}

	vectors := readJSONFile[cancelVectors](t, filepath.Join(specDir(t), "vectors", "cancellation.json"))
	if len(vectors.Cases) == 0 {
		t.Fatal("expected non-empty cancellation.json cases")
	}

	for _, tc := range vectors.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			if tc.Request != nil && len(tc.Events) > 0 {
				ch := make(chan StreamEvent, len(tc.Events))
				for _, ev := range tc.Events {
					ch <- ev
				}
				close(ch)

				resp, err := CollectInferenceResponse(context.Background(), *tc.Request, ch, nil)
				if tc.ExpectedOutcome == "error" {
					gwErr, ok := IsGatewayClientError(err)
					if !ok {
						t.Fatalf("expected GatewayClientError, got: %v", err)
					}
					if gwErr.Code != tc.ExpectedError.Code || gwErr.Retryable != tc.ExpectedError.Retryable {
						t.Fatalf("got (%q, retryable=%v), want (%q, retryable=%v)",
							gwErr.Code, gwErr.Retryable, tc.ExpectedError.Code, tc.ExpectedError.Retryable)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !reflect.DeepEqual(*resp, *tc.ExpectedResponse) {
					gotJSON, _ := json.MarshalIndent(resp, "", "  ")
					wantJSON, _ := json.MarshalIndent(tc.ExpectedResponse, "", "  ")
					t.Fatalf("response mismatch:\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
				}
				return
			}

			if tc.NativeError != nil {
				var native error
				if strings.EqualFold(tc.NativeError.Name, "AbortError") {
					native = &AbortError{Message: tc.NativeError.Message}
				}
				opts := NormalizeErrorOptions{}
				if tc.Context != nil {
					opts.Provider = tc.Context.Provider
					opts.Model = tc.Context.Model
				}
				gwErr := NormalizeError(native, opts)
				if gwErr.Code != tc.ExpectedError.Code || gwErr.Retryable != tc.ExpectedError.Retryable {
					t.Fatalf("got (%q, retryable=%v), want (%q, retryable=%v)",
						gwErr.Code, gwErr.Retryable, tc.ExpectedError.Code, tc.ExpectedError.Retryable)
				}
			}
		})
	}
}
