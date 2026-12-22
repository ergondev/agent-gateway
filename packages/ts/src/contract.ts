import type { StreamEvent } from "./events.js";

/**
 * Supported provider identifiers.
 * Note: Kimi / Moonshot is intentionally excluded and retired.
 */
export const SUPPORTED_PROVIDERS = [
  "claude",
  "codex",
  "agy",
  "grok",
  "openai",
  "anthropic",
  "gemini",
  "xai",
  "zai",
  "opencode",
  "subq",
  "bedrock-mantle",
  "local",
] as const;

export type ProviderId = (typeof SUPPORTED_PROVIDERS)[number];

/**
 * Authentication / transport mode for an inference request.
 * Direct HTTP adapters only allow "api_key" and "local" unless explicitly overridden.
 */
export type AuthMode = "sdk" | "cli" | "api_key" | "local";

export type ReasoningEffort =
  | "none"
  | "minimal"
  | "low"
  | "medium"
  | "high"
  | "xhigh";

export type MessageRole = "system" | "user" | "assistant" | "tool";

export interface TextContentPart {
  readonly type: "text";
  readonly text: string;
}

export interface ImageUrlContentPart {
  readonly type: "image_url";
  readonly url: string;
  readonly mimeType?: string;
}

export interface ToolResultContentPart {
  readonly type: "tool_result";
  readonly toolCallId: string;
  readonly content: string;
  readonly isError?: boolean;
}

export type MessageContentPart =
  | TextContentPart
  | ImageUrlContentPart
  | ToolResultContentPart;

export interface InferenceMessage {
  readonly role: MessageRole;
  readonly content: string | readonly MessageContentPart[];
  readonly name?: string;
  readonly toolCallId?: string;
  readonly toolCalls?: readonly ToolCall[];
}

export interface ToolDefinition {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly strict?: boolean;
}

export type ResponseFormat =
  | { readonly type: "text" }
  | { readonly type: "json_object" }
  | {
      readonly type: "json_schema";
      readonly jsonSchema: {
        readonly name: string;
        readonly description?: string;
        readonly schema: Readonly<Record<string, unknown>>;
        readonly strict?: boolean;
      };
    };

export interface RequestMetadata {
  readonly project?: string;
  readonly issue?: string;
  readonly agent?: string;
  readonly sessionId?: string;
  readonly requestId?: string;
  readonly tags?: Readonly<Record<string, string>>;
}

export interface InferenceRequest {
  readonly provider: ProviderId;
  readonly model: string;
  readonly messages?: readonly InferenceMessage[];
  readonly prompt?: string;
  readonly system?: string;
  readonly tools?: readonly ToolDefinition[];
  readonly responseFormat?: ResponseFormat;
  readonly temperature?: number;
  readonly maxTokens?: number;
  readonly reasoningEffort?: ReasoningEffort;
  readonly metadata?: RequestMetadata;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly authMode?: AuthMode;
  readonly adapterOptions?: Readonly<Record<string, unknown>>;
}

export interface ToolCall {
  readonly id: string;
  readonly name: string;
  readonly argumentsJson: string;
  readonly arguments?: unknown;
}

export type FinishReason =
  | "stop"
  | "length"
  | "tool_calls"
  | "content_filter"
  | "cancelled"
  | "error"
  | "unknown";

export interface UsageMetrics {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly reasoningTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly costUsdMicros: number;
}

export interface TimingMetrics {
  readonly startedAtMs: number;
  readonly ttftMs: number | null;
  readonly durationMs: number;
}

export interface InferenceResponse {
  readonly text: string;
  readonly thinking: string;
  readonly toolCalls: readonly ToolCall[];
  readonly finishReason: FinishReason;
  readonly usage: UsageMetrics;
  readonly timing: TimingMetrics;
  readonly provider: ProviderId;
  readonly model: string;
}

export type ClockFn = () => number;

export interface GatewayAdapter {
  readonly name: string;
  readonly supportedProviders: readonly ProviderId[];
  readonly supportedAuthModes: readonly AuthMode[];
  stream(request: InferenceRequest): AsyncIterable<StreamEvent>;
}
