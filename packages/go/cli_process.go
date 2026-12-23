package agentgateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultCLIMaxLineBytes   = 1_048_576
	defaultCLIMaxStderrBytes = 65_536
	defaultCLIKillGraceMs    = 3_000
)

// CommandFactory creates an *exec.Cmd for a CLI invocation (injectable for deterministic tests).
type CommandFactory func(ctx context.Context, binary string, args []string) *exec.Cmd

// CLIStreamOptions configures a subprocess CLI streaming execution.
type CLIStreamOptions struct {
	Binary            string
	Argv              []string
	StdinText         string
	Cwd               string
	Env               map[string]string
	InheritProcessEnv bool
	KillGraceMs       int64
	MaxLineBytes      int
	MaxStderrBytes    int
	CommandFactory    CommandFactory
	Provider          ProviderId
	Model             string
	AuthMode          AuthMode
	RequestID         string
	Clock             ClockFn
}

var safeBaseEnvKeys = map[string]struct{}{
	"PATH":                {},
	"HOME":                {},
	"USER":                {},
	"LOGNAME":             {},
	"SHELL":               {},
	"TERM":                {},
	"LANG":                {},
	"TMPDIR":              {},
	"TEMP":                {},
	"TMP":                 {},
	"TZ":                  {},
	"NO_COLOR":            {},
	"COLORTERM":           {},
	"SSL_CERT_FILE":       {},
	"SSL_CERT_DIR":        {},
	"NODE_EXTRA_CA_CERTS": {},
	"SYSTEMROOT":          {},
	"COMSPEC":             {},
	"APPDATA":             {},
	"LOCALAPPDATA":        {},
	"USERPROFILE":         {},
}

func buildChildEnv(overrides map[string]string, inheritProcessEnv bool) []string {
	merged := make(map[string]string)
	for _, entry := range os.Environ() {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if inheritProcessEnv {
			merged[key] = val
			continue
		}
		if _, safe := safeBaseEnvKeys[key]; safe || strings.HasPrefix(key, "LC_") || strings.HasPrefix(key, "XDG_") {
			merged[key] = val
		}
	}
	for k, v := range overrides {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}

func msToDuration(ms int64) time.Duration {
	return time.Duration(ms) * time.Millisecond
}

func readBoundedLine(reader *bufio.Reader, maxBytes int) (line string, eof bool, tooLong bool, err error) {
	var buf []byte
	for {
		frag, readErr := reader.ReadSlice('\n')
		if len(frag) > 0 {
			hasNewline := frag[len(frag)-1] == '\n'
			chunk := frag
			if hasNewline {
				chunk = frag[:len(frag)-1]
			}
			if len(buf)+len(chunk) > maxBytes {
				return "", false, true, nil
			}
			buf = append(buf, chunk...)
			if hasNewline {
				if len(buf) > 0 && buf[len(buf)-1] == '\r' {
					buf = buf[:len(buf)-1]
				}
				return string(buf), false, false, nil
			}
		}
		if readErr == nil {
			continue
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			if len(buf) > maxBytes {
				return "", false, true, nil
			}
			continue
		}
		if errors.Is(readErr, io.EOF) {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' {
				buf = buf[:len(buf)-1]
			}
			return string(buf), true, false, nil
		}
		return "", false, false, readErr
	}
}

func captureBoundedStderr(r io.Reader, maxBytes int) string {
	var buf bytes.Buffer
	truncated := false
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 && !truncated {
			remaining := maxBytes - buf.Len()
			if n > remaining {
				if remaining > 0 {
					buf.Write(tmp[:remaining])
				}
				buf.WriteString("... [truncated]")
				truncated = true
			} else {
				buf.Write(tmp[:n])
			}
		}
		if err != nil {
			break
		}
	}
	return buf.String()
}

func parseJSONObjectLine(line string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asFloat64(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func asInt64(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func extractCLIUsage(raw any) *PartialUsageMetrics {
	u, ok := asMap(raw)
	if !ok {
		return nil
	}
	patch := &PartialUsageMetrics{}
	hasAny := false

	for _, key := range []string{"inputTokens", "input_tokens", "prompt_tokens"} {
		if v, ok := asInt64(u[key]); ok {
			patch.InputTokens = int64Ptr(v)
			hasAny = true
			break
		}
	}
	for _, key := range []string{"outputTokens", "output_tokens", "completion_tokens"} {
		if v, ok := asInt64(u[key]); ok {
			patch.OutputTokens = int64Ptr(v)
			hasAny = true
			break
		}
	}
	for _, key := range []string{"reasoningTokens", "reasoning_tokens", "thoughts_tokens"} {
		if v, ok := asInt64(u[key]); ok {
			patch.ReasoningTokens = int64Ptr(v)
			hasAny = true
			break
		}
	}
	for _, key := range []string{"cacheReadTokens", "cache_read_tokens", "cache_read_input_tokens", "cached_tokens", "cached_input_tokens"} {
		if v, ok := asInt64(u[key]); ok {
			patch.CacheReadTokens = int64Ptr(v)
			hasAny = true
			break
		}
	}
	for _, key := range []string{"cacheWriteTokens", "cache_write_tokens", "cache_creation_input_tokens"} {
		if v, ok := asInt64(u[key]); ok {
			patch.CacheWriteTokens = int64Ptr(v)
			hasAny = true
			break
		}
	}
	if v, ok := asInt64(u["costUsdMicros"]); ok {
		patch.CostUsdMicros = int64Ptr(v)
		hasAny = true
	} else if v, ok := asInt64(u["cost_usd_micros"]); ok {
		patch.CostUsdMicros = int64Ptr(v)
		hasAny = true
	} else {
		for _, key := range []string{"costUsd", "cost_usd", "total_cost_usd"} {
			if f, ok := asFloat64(u[key]); ok {
				patch.CostUsdMicros = int64Ptr(USDToMicros(f))
				hasAny = true
				break
			}
		}
	}

	if !hasAny {
		return nil
	}
	return patch
}

func computeIncrementalDelta(previous, current string) string {
	if strings.HasPrefix(current, previous) {
		return current[len(previous):]
	}
	return current
}

func mapClaudeStopReason(reason string) FinishReason {
	switch reason {
	case "end_turn", "stop_sequence", "success":
		return FinishReasonStop
	case "max_tokens", "error_max_turns":
		return FinishReasonLength
	case "tool_use":
		return FinishReasonToolCalls
	case "refusal":
		return FinishReasonContentFilter
	default:
		return FinishReasonUnknown
	}
}

func sendEvent(ctx context.Context, ch chan<- StreamEvent, ev StreamEvent) bool {
	if ctx == nil {
		ch <- ev
		return true
	}
	select {
	case ch <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}

func trySendEvent(ch chan<- StreamEvent, ev StreamEvent) bool {
	select {
	case ch <- ev:
		return true
	default:
		return false
	}
}

// streamCLIProcess executes an unmodified CLI binary with argv-only execution,
// POSIX process-group cleanup, safe environment isolation, EPIPE-safe stdin,
// and bounded stdout/stderr buffers.
func streamCLIProcess(ctx context.Context, opts CLIStreamOptions) <-chan StreamEvent {
	ch := make(chan StreamEvent, 32)

	go func() {
		defer close(ch)

		if ctx == nil {
			ctx = context.Background()
		}

		envSecrets := make([]string, 0, len(opts.Env))
		for _, v := range opts.Env {
			if v != "" {
				envSecrets = appendHeaderSecrets(envSecrets, v)
			}
		}

		events := NewEventFactory(opts.Provider, opts.Model, opts.Clock)

		if err := ctx.Err(); err != nil {
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(opts.Provider),
				Model:    opts.Model,
				Secrets:  envSecrets,
			})))
			return
		}

		maxLineBytes := opts.MaxLineBytes
		if maxLineBytes <= 0 {
			maxLineBytes = defaultCLIMaxLineBytes
		}
		maxStderrBytes := opts.MaxStderrBytes
		if maxStderrBytes <= 0 {
			maxStderrBytes = defaultCLIMaxStderrBytes
		}
		killGraceMs := opts.KillGraceMs
		if killGraceMs <= 0 {
			killGraceMs = defaultCLIKillGraceMs
		}

		// Use a dedicated child context so we can control SIGTERM -> SIGKILL process-group termination.
		cmdCtx, cancelCmd := context.WithCancel(context.Background())
		defer cancelCmd()

		var cmd *exec.Cmd
		if opts.CommandFactory != nil {
			cmd = opts.CommandFactory(cmdCtx, opts.Binary, opts.Argv)
		} else {
			cmd = exec.CommandContext(cmdCtx, opts.Binary, opts.Argv...)
		}
		if opts.Cwd != "" {
			cmd.Dir = opts.Cwd
		}
		cmd.Env = buildChildEnv(opts.Env, opts.InheritProcessEnv)
		configureProcessGroup(cmd)
		cmd.Cancel = func() error {
			signalProcessGroup(cmd, syscall.SIGTERM)
			return nil
		}
		cmd.WaitDelay = msToDuration(killGraceMs)

		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			sendEvent(ctx, ch, events.Error(NewGatewayClientError(
				ErrorCodeProviderUnavailable,
				RedactSecrets(fmt.Sprintf("Failed to open stdin for %q: %v", opts.Binary, err), envSecrets...),
				WithProvider(string(opts.Provider)),
				WithModel(opts.Model),
			)))
			return
		}
		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdinPipe.Close()
			sendEvent(ctx, ch, events.Error(NewGatewayClientError(
				ErrorCodeProviderUnavailable,
				RedactSecrets(fmt.Sprintf("Failed to open stdout for %q: %v", opts.Binary, err), envSecrets...),
				WithProvider(string(opts.Provider)),
				WithModel(opts.Model),
			)))
			return
		}
		stderrPipe, err := cmd.StderrPipe()
		if err != nil {
			_ = stdinPipe.Close()
			_ = stdoutPipe.Close()
			sendEvent(ctx, ch, events.Error(NewGatewayClientError(
				ErrorCodeProviderUnavailable,
				RedactSecrets(fmt.Sprintf("Failed to open stderr for %q: %v", opts.Binary, err), envSecrets...),
				WithProvider(string(opts.Provider)),
				WithModel(opts.Model),
			)))
			return
		}

		if err := cmd.Start(); err != nil {
			sendEvent(ctx, ch, events.Error(NewGatewayClientError(
				ErrorCodeProviderUnavailable,
				RedactSecrets(fmt.Sprintf("Failed to spawn %q: %v", opts.Binary, err), envSecrets...),
				WithProvider(string(opts.Provider)),
				WithModel(opts.Model),
			)))
			return
		}

		var (
			terminateOnce sync.Once
			exitedCh      = make(chan struct{})
		)
		terminateChild := func() {
			terminateOnce.Do(func() {
				signalProcessGroup(cmd, syscall.SIGTERM)
				cancelCmd()
				go func() {
					timer := time.NewTimer(msToDuration(killGraceMs))
					defer timer.Stop()
					select {
					case <-exitedCh:
						return
					case <-timer.C:
						signalProcessGroup(cmd, syscall.SIGKILL)
					}
				}()
			})
		}

		// Watch parent context cancellation to terminate child process group immediately.
		stopWatch := context.AfterFunc(ctx, func() {
			terminateChild()
		})
		defer stopWatch()

		// Capture stderr with bounded memory while draining pipe.
		var (
			stderrText string
			stderrWG   sync.WaitGroup
		)
		stderrWG.Add(1)
		go func() {
			defer stderrWG.Done()
			stderrText = captureBoundedStderr(stderrPipe, maxStderrBytes)
		}()

		// EPIPE-safe stdin writer goroutine.
		go func() {
			defer func() { _ = stdinPipe.Close() }()
			if opts.StdinText != "" {
				_, _ = io.WriteString(stdinPipe, opts.StdinText)
			}
		}()

		authMode := opts.AuthMode
		if authMode == "" {
			authMode = AuthModeCLI
		}
		if !sendEvent(ctx, ch, events.Start(authMode, opts.RequestID)) {
			terminateChild()
			_ = stdoutPipe.Close()
			stderrWG.Wait()
			_ = cmd.Wait()
			close(exitedCh)
			return
		}

		if err := ctx.Err(); err != nil {
			terminateChild()
			_ = stdoutPipe.Close()
			stderrWG.Wait()
			_ = cmd.Wait()
			close(exitedCh)
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(opts.Provider),
				Model:    opts.Model,
				Secrets:  envSecrets,
			})))
			return
		}

		var (
			ttftMs         *int64
			usage          = EmptyUsage()
			finishReason   = FinishReasonStop
			emittedError   bool
			sawStreamDelta bool
			pendingTools   = make(map[int]*pendingToolDelta)
			itemTextState  = make(map[string]string)
			emittedToolIDs = make(map[string]struct{})
		)

		recordFirstToken := func() {
			if ttftMs == nil {
				v := events.Elapsed()
				ttftMs = &v
			}
		}

		emit := func(ev StreamEvent) bool {
			return sendEvent(ctx, ch, ev)
		}

		processLine := func(line string) bool {
			if line == "" {
				return false
			}
			obj, isJSON := parseJSONObjectLine(line)
			if !isJSON {
				recordFirstToken()
				return !emit(events.TextDelta(line+"\n", nil))
			}

			evType, _ := asString(obj["type"])

			// Claude CLI stream-json wrapper (`stream_event` / `assistant` / `result`)
			if evType == "stream_event" {
				rawEvent, ok := asMap(obj["event"])
				if !ok {
					return false
				}
				rawType, _ := asString(rawEvent["type"])
				idx := 0
				if v, ok := asInt64(rawEvent["index"]); ok {
					idx = int(v)
				}
				switch rawType {
				case "message_start":
					if msgObj, ok := asMap(rawEvent["message"]); ok {
						if patch := extractCLIUsage(msgObj["usage"]); patch != nil {
							usage = MergeUsage(usage, *patch)
							if !emit(events.Usage(*patch)) {
								return true
							}
						}
					}
				case "content_block_start":
					if block, ok := asMap(rawEvent["content_block"]); ok {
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
					if delta, ok := asMap(rawEvent["delta"]); ok {
						deltaType, _ := asString(delta["type"])
						switch deltaType {
						case "thinking_delta":
							if t, ok := asString(delta["thinking"]); ok {
								sawStreamDelta = true
								recordFirstToken()
								if !emit(events.ThinkingDelta(t, intPtr(idx))) {
									return true
								}
							}
						case "text_delta":
							if t, ok := asString(delta["text"]); ok {
								sawStreamDelta = true
								recordFirstToken()
								if !emit(events.TextDelta(t, intPtr(idx))) {
									return true
								}
							}
						case "input_json_delta":
							if pj, ok := asString(delta["partial_json"]); ok {
								sawStreamDelta = true
								recordFirstToken()
								if pending, exists := pendingTools[idx]; exists {
									pending.argumentsJSON.WriteString(pj)
									if !emit(events.ToolCallDelta(idx, pending.id, pending.name, pj)) {
										return true
									}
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
						if !emit(events.ToolCall(ToolCall{
							ID:            pending.id,
							Name:          pending.name,
							ArgumentsJSON: argsJSON,
							Arguments:     safeParseJSON(argsJSON),
						}, intPtr(idx))) {
							return true
						}
					}
				case "message_delta":
					if delta, ok := asMap(rawEvent["delta"]); ok {
						if sr, ok := asString(delta["stop_reason"]); ok {
							finishReason = mapClaudeStopReason(sr)
						}
					}
					if patch := extractCLIUsage(rawEvent["usage"]); patch != nil {
						usage = MergeUsage(usage, *patch)
						if !emit(events.Usage(*patch)) {
							return true
						}
					}
				}
				return false
			}

			if evType == "assistant" && !sawStreamDelta {
				if msgObj, ok := asMap(obj["message"]); ok {
					if contentSlice, ok := msgObj["content"].([]any); ok {
						for i, rawBlock := range contentSlice {
							block, ok := asMap(rawBlock)
							if !ok {
								continue
							}
							bType, _ := asString(block["type"])
							switch bType {
							case "thinking":
								if t, ok := asString(block["thinking"]); ok {
									recordFirstToken()
									if !emit(events.ThinkingDelta(t, intPtr(i))) {
										return true
									}
								}
							case "text":
								if t, ok := asString(block["text"]); ok {
									recordFirstToken()
									if !emit(events.TextDelta(t, intPtr(i))) {
										return true
									}
								}
							case "tool_use":
								recordFirstToken()
								inputVal := block["input"]
								if inputVal == nil {
									inputVal = map[string]any{}
								}
								var argsJSON string
								var parsedArgs any
								if s, ok := asString(inputVal); ok {
									argsJSON = s
									parsedArgs = safeParseJSON(s)
								} else {
									b, _ := json.Marshal(inputVal)
									argsJSON = string(b)
									parsedArgs = inputVal
								}
								id, _ := asString(block["id"])
								if id == "" {
									id = fmt.Sprintf("tool_%d", i)
								}
								name, _ := asString(block["name"])
								if name == "" {
									name = "unknown"
								}
								if !emit(events.ToolCall(ToolCall{
									ID:            id,
									Name:          name,
									ArgumentsJSON: argsJSON,
									Arguments:     parsedArgs,
								}, intPtr(i))) {
									return true
								}
							}
						}
					}
					if patch := extractCLIUsage(msgObj["usage"]); patch != nil {
						usage = MergeUsage(usage, *patch)
						if !emit(events.Usage(*patch)) {
							return true
						}
					}
				}
				return false
			}

			// Codex CLI JSONL events (`item.started`, `item.updated`, `item.completed`, `turn.completed`, `turn.failed`)
			if evType == "item.started" || evType == "item.updated" || evType == "item.completed" {
				item, ok := asMap(obj["item"])
				if !ok {
					return false
				}
				itemType, _ := asString(item["type"])
				itemID, _ := asString(item["id"])
				if itemID == "" {
					itemID = itemType + "_0"
				}
				switch itemType {
				case "reasoning":
					fullText, _ := asString(item["text"])
					delta := computeIncrementalDelta(itemTextState[itemID], fullText)
					if delta != "" {
						itemTextState[itemID] = fullText
						recordFirstToken()
						if !emit(events.ThinkingDelta(delta, nil)) {
							return true
						}
					}
				case "agent_message", "message":
					fullText, _ := asString(item["text"])
					delta := computeIncrementalDelta(itemTextState[itemID], fullText)
					if delta != "" {
						itemTextState[itemID] = fullText
						recordFirstToken()
						if !emit(events.TextDelta(delta, nil)) {
							return true
						}
					}
				case "mcp_tool_call", "function_call", "command_execution":
					if evType == "item.completed" {
						if _, seen := emittedToolIDs[itemID]; !seen {
							emittedToolIDs[itemID] = struct{}{}
							recordFirstToken()
							name, _ := asString(item["tool"])
							if name == "" {
								name, _ = asString(item["name"])
							}
							if name == "" {
								if itemType == "command_execution" {
									name = "command_execution"
								} else {
									name = "tool_call"
								}
							}
							rawArgs := item["arguments"]
							if rawArgs == nil {
								if itemType == "command_execution" {
									rawArgs = map[string]any{"command": item["command"]}
								} else {
									rawArgs = map[string]any{}
								}
							}
							var argsJSON string
							var parsedArgs any
							if s, ok := asString(rawArgs); ok {
								argsJSON = s
								parsedArgs = safeParseJSON(s)
							} else {
								b, _ := json.Marshal(rawArgs)
								argsJSON = string(b)
								parsedArgs = rawArgs
							}
							if !emit(events.ToolCall(ToolCall{
								ID:            itemID,
								Name:          name,
								ArgumentsJSON: argsJSON,
								Arguments:     parsedArgs,
							}, nil)) {
								return true
							}
						}
					}
				}
				return false
			}

			if evType == "turn.completed" {
				if patch := extractCLIUsage(obj["usage"]); patch != nil {
					usage = MergeUsage(usage, *patch)
					if !emit(events.Usage(*patch)) {
						return true
					}
				}
				return false
			}

			if evType == "turn.failed" {
				msg := "Codex CLI turn failed"
				if errObj, ok := asMap(obj["error"]); ok {
					if m, ok := asString(errObj["message"]); ok && m != "" {
						msg = m
					}
				} else if m, ok := asString(obj["message"]); ok && m != "" {
					msg = m
				}
				emittedError = true
				_ = emit(events.Error(NormalizeError(errors.New(msg), NormalizeErrorOptions{
					Provider: string(opts.Provider),
					Model:    opts.Model,
					Secrets:  envSecrets,
				})))
				return true
			}

			// Generic CLI JSONL events (`agy`, `grok`, etc.)
			switch evType {
			case "thinking_delta", "thinking", "reasoning_delta", "reasoning":
				text, _ := asString(obj["delta"])
				if text == "" {
					text, _ = asString(obj["thinking"])
				}
				if text == "" {
					text, _ = asString(obj["text"])
				}
				if text != "" {
					recordFirstToken()
					if !emit(events.ThinkingDelta(text, nil)) {
						return true
					}
				}
				return false

			case "text_delta", "text", "content_delta", "assistant_delta", "message":
				text, _ := asString(obj["delta"])
				if text == "" {
					text, _ = asString(obj["text"])
				}
				if text == "" {
					text, _ = asString(obj["content"])
				}
				if text != "" {
					recordFirstToken()
					if !emit(events.TextDelta(text, nil)) {
						return true
					}
				}
				return false

			case "tool_call":
				recordFirstToken()
				rawArgs := obj["arguments"]
				if rawArgs == nil {
					rawArgs = obj["input"]
				}
				if rawArgs == nil {
					rawArgs = map[string]any{}
				}
				var argsJSON string
				var parsedArgs any
				if s, ok := asString(rawArgs); ok {
					argsJSON = s
					parsedArgs = safeParseJSON(s)
				} else {
					b, _ := json.Marshal(rawArgs)
					argsJSON = string(b)
					parsedArgs = rawArgs
				}
				id, _ := asString(obj["id"])
				if id == "" {
					id = fmt.Sprintf("tool_%d", events.Elapsed())
				}
				name, _ := asString(obj["name"])
				if name == "" {
					name = "unknown"
				}
				if !emit(events.ToolCall(ToolCall{
					ID:            id,
					Name:          name,
					ArgumentsJSON: argsJSON,
					Arguments:     parsedArgs,
				}, nil)) {
					return true
				}
				return false

			case "usage":
				raw := obj["usage"]
				if raw == nil {
					raw = obj
				}
				if patch := extractCLIUsage(raw); patch != nil {
					usage = MergeUsage(usage, *patch)
					if !emit(events.Usage(*patch)) {
						return true
					}
				}
				return false

			case "done", "result":
				if patch := extractCLIUsage(obj["usage"]); patch != nil {
					if totalCost, ok := asFloat64(obj["total_cost_usd"]); ok && patch.CostUsdMicros == nil {
						patch.CostUsdMicros = int64Ptr(USDToMicros(totalCost))
					}
					usage = MergeUsage(usage, *patch)
					if !emit(events.Usage(*patch)) {
						return true
					}
				} else if totalCost, ok := asFloat64(obj["total_cost_usd"]); ok {
					patch := PartialUsageMetrics{CostUsdMicros: int64Ptr(USDToMicros(totalCost))}
					usage = MergeUsage(usage, patch)
					if !emit(events.Usage(patch)) {
						return true
					}
				}
				if isErr, ok := obj["is_error"].(bool); ok && isErr {
					errText, _ := asString(obj["result"])
					if errText == "" {
						errText = fmt.Sprintf("%s CLI returned an error result", opts.Binary)
					}
					emittedError = true
					_ = emit(events.Error(NewGatewayClientError(
						ErrorCodeUpstreamError,
						RedactSecrets(errText, envSecrets...),
						WithProvider(string(opts.Provider)),
						WithModel(opts.Model),
					)))
					return true
				}
				if text, ok := asString(obj["text"]); ok && text != "" {
					recordFirstToken()
					if !emit(events.TextDelta(text, nil)) {
						return true
					}
				}
				if fr, ok := asString(obj["finishReason"]); ok && fr != "" {
					finishReason = FinishReason(fr)
				} else if sub, ok := asString(obj["subtype"]); ok && sub != "" && finishReason == FinishReasonStop {
					if mapped := mapClaudeStopReason(sub); mapped != FinishReasonUnknown {
						finishReason = mapped
					}
				}
				return false

			case "error":
				msg, _ := asString(obj["message"])
				if msg == "" {
					msg, _ = asString(obj["error"])
				}
				if msg == "" {
					msg = fmt.Sprintf("%s CLI emitted an error event", opts.Binary)
				}
				emittedError = true
				_ = emit(events.Error(NormalizeError(errors.New(msg), NormalizeErrorOptions{
					Provider: string(opts.Provider),
					Model:    opts.Model,
					Secrets:  envSecrets,
				})))
				return true
			}

			// Fallback for generic JSON objects with text/content field.
			if text, ok := asString(obj["text"]); ok && text != "" {
				recordFirstToken()
				if !emit(events.TextDelta(text, nil)) {
					return true
				}
			} else if content, ok := asString(obj["content"]); ok && content != "" {
				recordFirstToken()
				if !emit(events.TextDelta(content, nil)) {
					return true
				}
			}
			return false
		}

		reader := bufio.NewReaderSize(stdoutPipe, 64*1024)
		var lineTooLong bool
		var readErr error
		for {
			if err := ctx.Err(); err != nil {
				terminateChild()
				break
			}
			line, eof, tooLong, rErr := readBoundedLine(reader, maxLineBytes)
			if tooLong {
				lineTooLong = true
				terminateChild()
				break
			}
			if rErr != nil {
				readErr = rErr
				break
			}
			if line != "" && !emittedError {
				if processLine(line) {
					terminateChild()
					break
				}
			}
			if eof {
				break
			}
		}

		_ = stdoutPipe.Close()
		stderrWG.Wait()
		waitErr := cmd.Wait()
		close(exitedCh)

		if err := ctx.Err(); err != nil {
			trySendEvent(ch, events.Error(NormalizeError(err, NormalizeErrorOptions{
				Provider: string(opts.Provider),
				Model:    opts.Model,
				Secrets:  envSecrets,
			})))
			return
		}

		if lineTooLong {
			sendEvent(ctx, ch, events.Error(NewGatewayClientError(
				ErrorCodeUpstreamError,
				RedactSecrets(fmt.Sprintf("%q stdout line exceeded maximum allowed size (%d bytes)", opts.Binary, maxLineBytes), envSecrets...),
				WithProvider(string(opts.Provider)),
				WithModel(opts.Model),
			)))
			return
		}

		if emittedError {
			return
		}

		if readErr != nil && !errors.Is(readErr, io.EOF) {
			sendEvent(ctx, ch, events.Error(NormalizeError(readErr, NormalizeErrorOptions{
				Provider: string(opts.Provider),
				Model:    opts.Model,
				Secrets:  envSecrets,
			})))
			return
		}

		if waitErr != nil {
			safeStderr := RedactSecrets(strings.TrimSpace(stderrText), envSecrets...)
			msg := safeStderr
			if msg == "" {
				msg = RedactSecrets(fmt.Sprintf("%q exited with error: %v", opts.Binary, waitErr), envSecrets...)
			}
			sendEvent(ctx, ch, events.Error(NormalizeError(errors.New(msg), NormalizeErrorOptions{
				Provider: string(opts.Provider),
				Model:    opts.Model,
				Secrets:  envSecrets,
			})))
			return
		}

		timing := TimingMetrics{
			StartedAtMs: events.StartedAtMs,
			TtftMs:      ttftMs,
			DurationMs:  events.Elapsed(),
		}
		sendEvent(ctx, ch, events.Done(finishReason, &usage, &timing))
	}()

	return ch
}
