package agentgateway

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess is invoked as a deterministic subprocess by CLI adapter tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	switch mode {
	case "agy-jsonl":
		fmt.Println(`{"type":"thinking_delta","delta":"Checking..."}`)
		fmt.Println(`{"type":"text_delta","delta":"Hello from agy"}`)
		fmt.Println(`{"type":"usage","inputTokens":10,"outputTokens":5,"costUsd":0.001}`)
		fmt.Println(`{"type":"done","finishReason":"stop"}`)
	case "claude-stream-json":
		fmt.Println(`{"type":"stream_event","event":{"type":"message_start","message":{"usage":{"input_tokens":30}}}}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Reason"}}}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Answer"}}}`)
		fmt.Println(`{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":9}}}`)
		fmt.Println(`{"type":"result","subtype":"success","total_cost_usd":0.002}`)
	case "codex-jsonl":
		fmt.Println(`{"type":"item.updated","item":{"id":"r1","type":"reasoning","text":"Step 1"}}`)
		fmt.Println(`{"type":"item.completed","item":{"id":"r1","type":"reasoning","text":"Step 1 done"}}`)
		fmt.Println(`{"type":"item.updated","item":{"id":"m1","type":"agent_message","text":"Hi"}}`)
		fmt.Println(`{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"Hi there"}}`)
		fmt.Println(`{"type":"turn.completed","usage":{"input_tokens":15,"output_tokens":7,"cached_input_tokens":3}}`)
	case "env-echo":
		secret := os.Getenv("OPENAI_API_KEY")
		if secret == "" {
			secret = "NONE"
		}
		custom := os.Getenv("CUSTOM_FLAG")
		fmt.Printf(`{"type":"text_delta","delta":"%s:%s"}`+"\n", secret, custom)
	case "early-exit":
		os.Exit(2)
	case "stderr-flood":
		_, _ = os.Stderr.WriteString(strings.Repeat("E", 200_000))
		os.Exit(1)
	case "long-stdout":
		fmt.Println(strings.Repeat("A", 10_000))
	case "hang":
		time.Sleep(30 * time.Second)
	case "stderr-secret":
		_, _ = os.Stderr.WriteString("upstream rejected key=" + os.Getenv("CUSTOM_SECRET_ENV") + "\n")
		os.Exit(1)
	case "turn-failed-secret":
		fmt.Printf(`{"type":"turn.failed","error":{"message":"bad cred %s"}}`+"\n", os.Getenv("CUSTOM_SECRET_ENV"))
	case "result-error-secret":
		fmt.Printf(`{"type":"result","is_error":true,"result":"denied for %s"}`+"\n", os.Getenv("CUSTOM_SECRET_ENV"))
	case "error-event-secret":
		fmt.Printf(`{"type":"error","message":"failed with %s"}`+"\n", os.Getenv("CUSTOM_SECRET_ENV"))
	case "flood-deltas":
		for i := 0; i < 500; i++ {
			fmt.Printf(`{"type":"text_delta","delta":"chunk-%d"}`+"\n", i)
		}
		time.Sleep(5 * time.Second)
	}
	os.Exit(0)
}

func helperCommandFactory(mode string) CommandFactory {
	return func(ctx context.Context, _ string, _ []string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=TestHelperProcess")
		return cmd
	}
}

func helperEnv(mode string, extra map[string]string) map[string]string {
	env := map[string]string{
		"GO_WANT_HELPER_PROCESS": "1",
		"HELPER_MODE":            mode,
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestCLIAdaptersRejectLeadingDashModels(t *testing.T) {
	badModels := []string{"--dangerous-flag", "-x", "model\n--evil", "model\x00bad"}

	agy := NewAgyCLIAdapter(AgyCLIAdapterOptions{})
	grok := NewGrokCLIAdapter(GrokCLIAdapterOptions{})
	claude := NewClaudeCLIAdapter(ClaudeCLIAdapterOptions{})
	codex := NewCodexCLIAdapter(CodexCLIAdapterOptions{})

	for _, m := range badModels {
		if _, err := agy.BuildArgs(InferenceRequest{Provider: ProviderAgy, Model: m, Prompt: "hi"}); err == nil {
			t.Errorf("agy accepted bad model %q", m)
		}
		if _, err := grok.BuildArgs(InferenceRequest{Provider: ProviderGrok, Model: m, Prompt: "hi"}); err == nil {
			t.Errorf("grok accepted bad model %q", m)
		}
		if _, err := claude.BuildArgs(InferenceRequest{Provider: ProviderClaude, Model: m, Prompt: "hi"}); err == nil {
			t.Errorf("claude accepted bad model %q", m)
		}
		if _, err := codex.BuildArgs(InferenceRequest{Provider: ProviderCodex, Model: m, Prompt: "hi"}); err == nil {
			t.Errorf("codex accepted bad model %q", m)
		}
	}
}

func TestCLIAdaptersStreamingNormalization(t *testing.T) {
	t.Run("agy", func(t *testing.T) {
		adapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("agy-jsonl"),
			Env:            helperEnv("agy-jsonl", nil),
		})
		req := InferenceRequest{Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Thinking != "Checking..." || resp.Text != "Hello from agy" || resp.Usage.CostUsdMicros != 1000 {
			t.Fatalf("unexpected agy response: %+v", resp)
		}
	})

	t.Run("claude", func(t *testing.T) {
		adapter := NewClaudeCLIAdapter(ClaudeCLIAdapterOptions{
			CommandFactory: helperCommandFactory("claude-stream-json"),
			Env:            helperEnv("claude-stream-json", nil),
		})
		req := InferenceRequest{Provider: ProviderClaude, Model: "claude-sonnet-4-5", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Thinking != "Reason" || resp.Text != "Answer" || resp.Usage.InputTokens != 30 || resp.Usage.OutputTokens != 9 || resp.Usage.CostUsdMicros != 2000 {
			t.Fatalf("unexpected claude response: %+v", resp)
		}
	})

	t.Run("codex", func(t *testing.T) {
		adapter := NewCodexCLIAdapter(CodexCLIAdapterOptions{
			CommandFactory: helperCommandFactory("codex-jsonl"),
			Env:            helperEnv("codex-jsonl", nil),
		})
		req := InferenceRequest{Provider: ProviderCodex, Model: "gpt-5.3-codex", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Thinking != "Step 1 done" || resp.Text != "Hi there" || resp.Usage.CacheReadTokens != 3 {
			t.Fatalf("unexpected codex response: %+v", resp)
		}
	})
}

func TestCLIAdapterSecurityControls(t *testing.T) {
	t.Run("isolates_parent_env_secrets", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "sk-proj-should-not-leak")
		adapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("env-echo"),
			Env:            helperEnv("env-echo", map[string]string{"CUSTOM_FLAG": "ok"}),
		})
		req := InferenceRequest{Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi"}
		resp, err := CollectInferenceResponse(context.Background(), req, adapter.Stream(context.Background(), req), nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resp.Text != "NONE:ok" {
			t.Fatalf("env leaked to child: got %q, want NONE:ok", resp.Text)
		}
	})

	t.Run("epipe_safe_large_stdin_on_early_exit", func(t *testing.T) {
		adapter := NewGrokCLIAdapter(GrokCLIAdapterOptions{
			CommandFactory: helperCommandFactory("early-exit"),
			Env:            helperEnv("early-exit", nil),
		})
		req := InferenceRequest{
			Provider: ProviderGrok,
			Model:    "grok-3",
			Prompt:   strings.Repeat("x", 2_000_000),
		}
		events := collectAllEvents(adapter.Stream(context.Background(), req))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil || last.Error.Code != ErrorCodeUpstreamError {
			t.Fatalf("expected upstream_error on early exit, got %+v", last)
		}
	})

	t.Run("bounds_stderr_and_stdout", func(t *testing.T) {
		stderrAdapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("stderr-flood"),
			Env:            helperEnv("stderr-flood", nil),
			MaxStderrBytes: 1024,
		})
		events := collectAllEvents(stderrAdapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi",
		}))
		last := events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil || !strings.Contains(last.Error.Message, "[truncated]") {
			t.Fatalf("expected truncated stderr error, got %+v", last)
		}

		stdoutAdapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("long-stdout"),
			Env:            helperEnv("long-stdout", nil),
			MaxLineBytes:   1024,
		})
		events = collectAllEvents(stdoutAdapter.Stream(context.Background(), InferenceRequest{
			Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi",
		}))
		last = events[len(events)-1]
		if last.Type != EventTypeError || last.Error == nil || !strings.Contains(last.Error.Message, "exceeded maximum allowed size") {
			t.Fatalf("expected bounded stdout error, got %+v", last)
		}
	})

	t.Run("cancels_hanging_process_on_context_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		adapter := NewAgyCLIAdapter(AgyCLIAdapterOptions{
			CommandFactory: helperCommandFactory("hang"),
			Env:            helperEnv("hang", nil),
			KillGraceMs:    150,
		})
		ch := adapter.Stream(ctx, InferenceRequest{
			Provider: ProviderAgy, Model: "gemini-3-pro", Prompt: "hi",
		})
		var seen []StreamEventType
		for ev := range ch {
			seen = append(seen, ev.Type)
			if ev.Type == EventTypeStart {
				cancel()
			}
			if ev.Type == EventTypeError {
				if ev.Error == nil || ev.Error.Code != ErrorCodeCancelled {
					t.Fatalf("expected cancelled error, got %+v", ev.Error)
				}
			}
		}
		if len(seen) != 2 || seen[0] != EventTypeStart || seen[1] != EventTypeError {
			t.Fatalf("expected [start error], got %v", seen)
		}
	})
}
