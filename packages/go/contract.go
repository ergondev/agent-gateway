package agentgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ProviderId identifies a supported inference provider.
// Kimi and Moonshot providers are intentionally excluded and retired.
type ProviderId string

const (
	ProviderClaude        ProviderId = "claude"
	ProviderCodex         ProviderId = "codex"
	ProviderAgy           ProviderId = "agy"
	ProviderGrok          ProviderId = "grok"
	ProviderOpenAI        ProviderId = "openai"
	ProviderAnthropic     ProviderId = "anthropic"
	ProviderGemini        ProviderId = "gemini"
	ProviderXAI           ProviderId = "xai"
	ProviderZAI           ProviderId = "zai"
	ProviderOpenCode      ProviderId = "opencode"
	ProviderSubq          ProviderId = "subq"
	ProviderBedrockMantle ProviderId = "bedrock-mantle"
	ProviderLocal         ProviderId = "local"
)

// SupportedProviders returns the canonical list of supported ProviderId values.
func SupportedProviders() []ProviderId {
	return []ProviderId{
		ProviderClaude,
		ProviderCodex,
		ProviderAgy,
		ProviderGrok,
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
}

// AuthMode specifies the authentication / transport mode for an inference request.
// Direct HTTP adapters only allow "api_key" and "local" unless explicitly overridden.
type AuthMode string

const (
	AuthModeSDK    AuthMode = "sdk"
	AuthModeCLI    AuthMode = "cli"
	AuthModeAPIKey AuthMode = "api_key"
	AuthModeLocal  AuthMode = "local"
)

// ReasoningEffort specifies the reasoning effort level for models that support it.
type ReasoningEffort string

const (
	ReasoningEffortNone    ReasoningEffort = "none"
	ReasoningEffortMinimal ReasoningEffort = "minimal"
	ReasoningEffortLow     ReasoningEffort = "low"
	ReasoningEffortMedium  ReasoningEffort = "medium"
	ReasoningEffortHigh    ReasoningEffort = "high"
	ReasoningEffortXHigh   ReasoningEffort = "xhigh"
)

// MessageRole identifies the role of a message in a conversation.
type MessageRole string

const (
	RoleSystem    MessageRole = "system"
	RoleUser      MessageRole = "user"
	RoleAssistant MessageRole = "assistant"
	RoleTool      MessageRole = "tool"
)

// FinishReason describes why generation ended.
type FinishReason string

const (
	FinishReasonStop          FinishReason = "stop"
	FinishReasonLength        FinishReason = "length"
	FinishReasonToolCalls     FinishReason = "tool_calls"
	FinishReasonContentFilter FinishReason = "content_filter"
	FinishReasonCancelled     FinishReason = "cancelled"
	FinishReasonError         FinishReason = "error"
	FinishReasonUnknown       FinishReason = "unknown"
)

// MessageContentPart represents a structured content part within an InferenceMessage.
type MessageContentPart struct {
	Type       string `json:"type"`
	Text       string `json:"text,omitempty"`
	URL        string `json:"url,omitempty"`
	MimeType   string `json:"mimeType,omitempty"`
	ToolCallID string `json:"toolCallId,omitempty"`
	Content    string `json:"content,omitempty"`
	IsError    *bool  `json:"isError,omitempty"`
}

// MessageContent holds either plain text or structured content parts.
// It marshals as a JSON string when Parts is empty, or as a JSON array when Parts is non-empty.
type MessageContent struct {
	Text  string
	Parts []MessageContentPart
}

// TextContent constructs a plain-text MessageContent.
func TextContent(text string) MessageContent {
	return MessageContent{Text: text}
}

// PartsContent constructs a multi-part MessageContent.
func PartsContent(parts ...MessageContentPart) MessageContent {
	return MessageContent{Parts: parts}
}

// MarshalJSON serialises MessageContent as either a JSON string or array of parts.
func (c MessageContent) MarshalJSON() ([]byte, error) {
	if len(c.Parts) > 0 {
		return json.Marshal(c.Parts)
	}
	return json.Marshal(c.Text)
}

// UnmarshalJSON deserialises MessageContent from either a JSON string or array of parts.
func (c *MessageContent) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		c.Text = ""
		c.Parts = nil
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		c.Text = text
		c.Parts = nil
		return nil
	}
	var parts []MessageContentPart
	if err := json.Unmarshal(data, &parts); err == nil {
		c.Text = ""
		c.Parts = parts
		return nil
	}
	return fmt.Errorf("message content must be a string or array of content parts")
}

// ToolCall represents a model-requested tool invocation.
type ToolCall struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ArgumentsJSON string `json:"argumentsJson"`
	Arguments     any    `json:"arguments,omitempty"`
}

// InferenceMessage represents a single turn in an inference conversation.
type InferenceMessage struct {
	Role       MessageRole    `json:"role"`
	Content    MessageContent `json:"content"`
	Name       string         `json:"name,omitempty"`
	ToolCallID string         `json:"toolCallId,omitempty"`
	ToolCalls  []ToolCall     `json:"toolCalls,omitempty"`
}

// ToolDefinition declares a callable tool for the model.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
	Strict      *bool          `json:"strict,omitempty"`
}

// JSONSchemaFormat configures structured JSON Schema output.
type JSONSchemaFormat struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Schema      map[string]any `json:"schema"`
	Strict      *bool          `json:"strict,omitempty"`
}

// ResponseFormat constrains the output format of an inference response.
type ResponseFormat struct {
	Type       string            `json:"type"`
	JSONSchema *JSONSchemaFormat `json:"jsonSchema,omitempty"`
}

// RequestMetadata holds attribution metadata attached to an inference request.
type RequestMetadata struct {
	Project   string            `json:"project,omitempty"`
	Issue     string            `json:"issue,omitempty"`
	Agent     string            `json:"agent,omitempty"`
	SessionID string            `json:"sessionId,omitempty"`
	RequestID string            `json:"requestId,omitempty"`
	Tags      map[string]string `json:"tags,omitempty"`
}

// InferenceRequest is the normalised cross-language inference request envelope.
type InferenceRequest struct {
	Provider        ProviderId         `json:"provider"`
	Model           string             `json:"model"`
	Messages        []InferenceMessage `json:"messages,omitempty"`
	Prompt          string             `json:"prompt,omitempty"`
	System          string             `json:"system,omitempty"`
	Tools           []ToolDefinition   `json:"tools,omitempty"`
	ResponseFormat  *ResponseFormat    `json:"responseFormat,omitempty"`
	Temperature     *float64           `json:"temperature,omitempty"`
	MaxTokens       *int               `json:"maxTokens,omitempty"`
	ReasoningEffort ReasoningEffort    `json:"reasoningEffort,omitempty"`
	Metadata        *RequestMetadata   `json:"metadata,omitempty"`
	TimeoutMs       *int64             `json:"timeoutMs,omitempty"`
	AuthMode        AuthMode           `json:"authMode,omitempty"`
	AdapterOptions  map[string]any     `json:"adapterOptions,omitempty"`
}

// UsageMetrics holds normalised integer token counts and micro-USD cost accounting.
type UsageMetrics struct {
	InputTokens      int64 `json:"inputTokens"`
	OutputTokens     int64 `json:"outputTokens"`
	ReasoningTokens  int64 `json:"reasoningTokens"`
	CacheReadTokens  int64 `json:"cacheReadTokens"`
	CacheWriteTokens int64 `json:"cacheWriteTokens"`
	CostUsdMicros    int64 `json:"costUsdMicros"`
}

// PartialUsageMetrics represents an incremental usage update emitted on a stream usage event.
type PartialUsageMetrics struct {
	InputTokens      *int64 `json:"inputTokens,omitempty"`
	OutputTokens     *int64 `json:"outputTokens,omitempty"`
	ReasoningTokens  *int64 `json:"reasoningTokens,omitempty"`
	CacheReadTokens  *int64 `json:"cacheReadTokens,omitempty"`
	CacheWriteTokens *int64 `json:"cacheWriteTokens,omitempty"`
	CostUsdMicros    *int64 `json:"costUsdMicros,omitempty"`
}

// TimingMetrics records millisecond latency measurements for an inference call.
type TimingMetrics struct {
	StartedAtMs int64  `json:"startedAtMs"`
	TtftMs      *int64 `json:"ttftMs"`
	DurationMs  int64  `json:"durationMs"`
}

// InferenceResponse is the aggregated response collected from a StreamEvent sequence.
type InferenceResponse struct {
	Text         string        `json:"text"`
	Thinking     string        `json:"thinking"`
	ToolCalls    []ToolCall    `json:"toolCalls"`
	FinishReason FinishReason  `json:"finishReason"`
	Usage        UsageMetrics  `json:"usage"`
	Timing       TimingMetrics `json:"timing"`
	Provider     ProviderId    `json:"provider"`
	Model        string        `json:"model"`
}

// ClockFn returns the current Unix timestamp in milliseconds.
type ClockFn func() int64

func defaultClock() int64 {
	return time.Now().UnixMilli()
}

func resolveClock(clock ClockFn) ClockFn {
	if clock != nil {
		return clock
	}
	return defaultClock
}

// GatewayAdapter streams normalised StreamEvent values for one or more providers.
type GatewayAdapter interface {
	Name() string
	SupportedProviders() []ProviderId
	SupportedAuthModes() []AuthMode
	Stream(ctx context.Context, req InferenceRequest) <-chan StreamEvent
}
