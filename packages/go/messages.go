package agentgateway

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// ModelPricing specifies per-million-token USD pricing for cost estimation.
type ModelPricing struct {
	InputPerMillionUSD      float64
	OutputPerMillionUSD     float64
	ReasoningPerMillionUSD  *float64
	CacheReadPerMillionUSD  *float64
	CacheWritePerMillionUSD *float64
}

// EmptyUsage returns zeroed UsageMetrics.
func EmptyUsage() UsageMetrics {
	return UsageMetrics{}
}

// MergeUsage merges non-nil fields from patch onto base (last defined field wins).
func MergeUsage(base UsageMetrics, patch PartialUsageMetrics) UsageMetrics {
	out := base
	if patch.InputTokens != nil {
		out.InputTokens = *patch.InputTokens
	}
	if patch.OutputTokens != nil {
		out.OutputTokens = *patch.OutputTokens
	}
	if patch.ReasoningTokens != nil {
		out.ReasoningTokens = *patch.ReasoningTokens
	}
	if patch.CacheReadTokens != nil {
		out.CacheReadTokens = *patch.CacheReadTokens
	}
	if patch.CacheWriteTokens != nil {
		out.CacheWriteTokens = *patch.CacheWriteTokens
	}
	if patch.CostUsdMicros != nil {
		out.CostUsdMicros = *patch.CostUsdMicros
	}
	return out
}

// UsageToPartial converts a full UsageMetrics into a PartialUsageMetrics with all fields populated.
func UsageToPartial(u UsageMetrics) *PartialUsageMetrics {
	in := u.InputTokens
	out := u.OutputTokens
	reas := u.ReasoningTokens
	cr := u.CacheReadTokens
	cw := u.CacheWriteTokens
	cost := u.CostUsdMicros
	return &PartialUsageMetrics{
		InputTokens:      &in,
		OutputTokens:     &out,
		ReasoningTokens:  &reas,
		CacheReadTokens:  &cr,
		CacheWriteTokens: &cw,
		CostUsdMicros:    &cost,
	}
}

// USDToMicros converts a USD amount to micro-USD (1 USD = 1,000,000 micros).
func USDToMicros(usd float64) int64 {
	if math.IsNaN(usd) || math.IsInf(usd, 0) || usd <= 0 {
		return 0
	}
	return int64(math.Round(usd * 1_000_000))
}

// ComputeCostUSDMicros computes costUsdMicros from usage and pricing when not already set.
func ComputeCostUSDMicros(usage UsageMetrics, pricing *ModelPricing) int64 {
	if usage.CostUsdMicros > 0 || pricing == nil {
		return usage.CostUsdMicros
	}
	inputCost := (float64(usage.InputTokens) * pricing.InputPerMillionUSD) / 1_000_000
	outputCost := (float64(usage.OutputTokens) * pricing.OutputPerMillionUSD) / 1_000_000
	reasoningRate := pricing.OutputPerMillionUSD
	if pricing.ReasoningPerMillionUSD != nil {
		reasoningRate = *pricing.ReasoningPerMillionUSD
	}
	reasoningCost := (float64(usage.ReasoningTokens) * reasoningRate) / 1_000_000
	cacheReadRate := 0.0
	if pricing.CacheReadPerMillionUSD != nil {
		cacheReadRate = *pricing.CacheReadPerMillionUSD
	}
	cacheReadCost := (float64(usage.CacheReadTokens) * cacheReadRate) / 1_000_000
	cacheWriteRate := 0.0
	if pricing.CacheWritePerMillionUSD != nil {
		cacheWriteRate = *pricing.CacheWritePerMillionUSD
	}
	cacheWriteCost := (float64(usage.CacheWriteTokens) * cacheWriteRate) / 1_000_000
	return USDToMicros(inputCost + outputCost + reasoningCost + cacheReadCost + cacheWriteCost)
}

var retiredProviders = map[string]struct{}{
	"kimi":       {},
	"moonshot":   {},
	"moonshotai": {},
}

// IsRetiredProvider reports whether provider is a retired/excluded provider (Kimi/Moonshot).
func IsRetiredProvider(provider string) bool {
	normalized := strings.TrimSpace(strings.ToLower(provider))
	if _, ok := retiredProviders[normalized]; ok {
		return true
	}
	return strings.HasPrefix(normalized, "kimi")
}

// ValidateInferenceRequest validates required fields and rejects retired providers.
func ValidateInferenceRequest(req InferenceRequest) error {
	rawProvider := strings.TrimSpace(string(req.Provider))
	if rawProvider == "" {
		return NewGatewayClientError(ErrorCodeInvalidRequest, "InferenceRequest.provider is required")
	}
	if IsRetiredProvider(rawProvider) {
		return NewGatewayClientError(
			ErrorCodeInvalidRequest,
			fmt.Sprintf("Provider %q is retired and unsupported by agent-gateway", rawProvider),
			WithProvider(rawProvider),
			WithModel(req.Model),
		)
	}
	if strings.TrimSpace(req.Model) == "" {
		return NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"InferenceRequest.model is required",
			WithProvider(string(req.Provider)),
		)
	}
	if len(req.Prompt) == 0 && len(req.Messages) == 0 {
		return NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"InferenceRequest requires either a non-empty prompt or messages array",
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}
	if req.TimeoutMs != nil && *req.TimeoutMs <= 0 {
		return NewGatewayClientError(
			ErrorCodeInvalidRequest,
			"InferenceRequest.timeoutMs must be a positive number",
			WithProvider(string(req.Provider)),
			WithModel(req.Model),
		)
	}
	return nil
}

// ContentToPlainText converts MessageContent to plain text.
func ContentToPlainText(content MessageContent) string {
	if len(content.Parts) == 0 {
		return content.Text
	}
	parts := make([]string, 0, len(content.Parts))
	for _, p := range content.Parts {
		switch p.Type {
		case "text":
			parts = append(parts, p.Text)
		case "tool_result":
			parts = append(parts, p.Content)
		default:
			parts = append(parts, fmt.Sprintf("[image: %s]", p.URL))
		}
	}
	return strings.Join(parts, "\n")
}

// NormalizeMessages extracts combined system instructions and non-system messages.
func NormalizeMessages(req InferenceRequest) (system string, messages []InferenceMessage) {
	var systemParts []string
	if strings.TrimSpace(req.System) != "" {
		systemParts = append(systemParts, req.System)
	}
	for _, msg := range req.Messages {
		if msg.Role == RoleSystem {
			txt := ContentToPlainText(msg.Content)
			if txt != "" {
				systemParts = append(systemParts, txt)
			}
		} else {
			messages = append(messages, msg)
		}
	}
	if req.Prompt != "" {
		messages = append(messages, InferenceMessage{
			Role:    RoleUser,
			Content: TextContent(req.Prompt),
		})
	}
	if len(systemParts) > 0 {
		system = strings.Join(systemParts, "\n\n")
	}
	return system, messages
}

// BuildSinglePrompt flattens a request into a single prompt string for CLI adapters.
func BuildSinglePrompt(req InferenceRequest) string {
	system, messages := NormalizeMessages(req)
	if len(messages) == 1 && messages[0].Role == RoleUser && system == "" {
		return ContentToPlainText(messages[0].Content)
	}
	var sections []string
	if system != "" {
		sections = append(sections, "System:\n"+system)
	}
	for _, msg := range messages {
		role := string(msg.Role)
		if len(role) > 0 {
			role = strings.ToUpper(role[:1]) + role[1:]
		}
		sections = append(sections, role+":\n"+ContentToPlainText(msg.Content))
	}
	return strings.Join(sections, "\n\n")
}

func safeParseJSON(jsonText string) any {
	var v any
	if err := json.Unmarshal([]byte(jsonText), &v); err != nil {
		return nil
	}
	return v
}

func int64Ptr(v int64) *int64 {
	return &v
}

func intPtr(v int) *int {
	return &v
}
