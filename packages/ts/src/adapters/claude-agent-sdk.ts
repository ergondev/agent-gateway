import type {
  AuthMode,
  ClockFn,
  FinishReason,
  GatewayAdapter,
  InferenceRequest,
  ProviderId,
  ToolCall,
  UsageMetrics,
} from "../contract.js";
import { GatewayClientError, normalizeError } from "../errors.js";
import { createEventFactory, type StreamEvent } from "../events.js";
import { createRequestAbortController } from "../internal/abort.js";
import {
  buildSinglePrompt,
  normalizeMessages,
  safeParseJson,
  validateInferenceRequest,
} from "../internal/messages.js";
import { emptyUsage, mergeUsage, usdToMicros } from "../internal/usage.js";

export interface ClaudeAgentSdkQueryParams {
  readonly prompt: string;
  readonly options?: Record<string, unknown>;
}

export interface ClaudeAgentSdkStream extends AsyncIterable<Record<string, unknown>> {
  interrupt?: () => Promise<void> | void;
  close?: () => Promise<void> | void;
}

export interface ClaudeAgentSdkModule {
  readonly query: (params: ClaudeAgentSdkQueryParams) => ClaudeAgentSdkStream;
}

export interface ClaudeAgentSdkAdapterOptions {
  /** Injectable SDK module loader for deterministic tests or custom bundling. */
  readonly loadSdk?: () => Promise<ClaudeAgentSdkModule>;
  /** Direct injectable query function (shorthand for loadSdk). */
  readonly query?: (params: ClaudeAgentSdkQueryParams) => ClaudeAgentSdkStream;
  /** Default options forwarded to @anthropic-ai/claude-agent-sdk query(). */
  readonly defaultQueryOptions?: Readonly<Record<string, unknown>>;
  /** Injectable clock for deterministic timing tests. */
  readonly clock?: ClockFn;
}

interface PendingToolBlock {
  id: string;
  name: string;
  argumentsJson: string;
}

async function defaultLoadClaudeSdk(): Promise<ClaudeAgentSdkModule> {
  const specifier = "@anthropic-ai/claude-agent-sdk";
  try {
    const mod = (await import(specifier)) as Partial<ClaudeAgentSdkModule>;
    if (typeof mod.query !== "function") {
      throw new Error("Loaded @anthropic-ai/claude-agent-sdk without a query() export");
    }
    return { query: mod.query };
  } catch (error) {
    throw new GatewayClientError(
      "provider_unavailable",
      'Optional peer dependency "@anthropic-ai/claude-agent-sdk" is not installed or failed to load.',
      { provider: "claude", cause: error },
    );
  }
}

function mapStopReason(reason: unknown): FinishReason {
  switch (reason) {
    case "end_turn":
    case "stop_sequence":
    case "success":
      return "stop";
    case "max_tokens":
    case "error_max_turns":
      return "length";
    case "tool_use":
      return "tool_calls";
    case "refusal":
      return "content_filter";
    default:
      return "unknown";
  }
}

function extractUsagePatch(raw: unknown): Partial<UsageMetrics> | undefined {
  if (!raw || typeof raw !== "object") {
    return undefined;
  }
  const u = raw as Record<string, unknown>;
  const patch: {
    inputTokens?: number;
    outputTokens?: number;
    reasoningTokens?: number;
    cacheReadTokens?: number;
    cacheWriteTokens?: number;
  } = {};

  if (typeof u["input_tokens"] === "number") {
    patch.inputTokens = u["input_tokens"];
  }
  if (typeof u["output_tokens"] === "number") {
    patch.outputTokens = u["output_tokens"];
  }
  if (typeof u["reasoning_tokens"] === "number") {
    patch.reasoningTokens = u["reasoning_tokens"];
  }
  if (typeof u["cache_read_input_tokens"] === "number") {
    patch.cacheReadTokens = u["cache_read_input_tokens"];
  }
  if (typeof u["cache_creation_input_tokens"] === "number") {
    patch.cacheWriteTokens = u["cache_creation_input_tokens"];
  }

  return Object.keys(patch).length > 0 ? patch : undefined;
}

/**
 * Official TypeScript SDK adapter for Anthropic Claude via @anthropic-ai/claude-agent-sdk.
 * Never shells out to `claude -p`.
 */
export class ClaudeAgentSdkAdapter implements GatewayAdapter {
  readonly name = "claude-agent-sdk";
  readonly supportedProviders: readonly ProviderId[] = ["claude"];
  readonly supportedAuthModes: readonly AuthMode[] = ["sdk"];

  private readonly options: ClaudeAgentSdkAdapterOptions;

  constructor(options: ClaudeAgentSdkAdapterOptions = {}) {
    this.options = options;
  }

  private async resolveSdk(): Promise<ClaudeAgentSdkModule> {
    if (this.options.query) {
      return { query: this.options.query };
    }
    if (this.options.loadSdk) {
      return this.options.loadSdk();
    }
    return defaultLoadClaudeSdk();
  }

  async *stream(request: InferenceRequest): AsyncIterable<StreamEvent> {
    validateInferenceRequest(request);
    const events = createEventFactory(request.provider, request.model, this.options.clock);
    const managedAbort = createRequestAbortController(request.signal, request.timeoutMs);

    let ttftMs: number | null = null;
    const recordFirstToken = (): void => {
      if (ttftMs === null) {
        ttftMs = events.elapsed();
      }
    };

    let usage: UsageMetrics = emptyUsage();
    let finishReason: FinishReason = "stop";
    let sawStreamDeltas = false;
    const pendingTools = new Map<number, PendingToolBlock>();
    let sdkStream: ClaudeAgentSdkStream | undefined;

    try {
      if (managedAbort.signal.aborted) {
        yield events.error(managedAbort.toError(request.provider, request.model));
        return;
      }

      const sdk = await this.resolveSdk();
      const { system } = normalizeMessages(request);
      const prompt = buildSinglePrompt({ ...request, system: undefined });

      const queryOptions: Record<string, unknown> = {
        ...this.options.defaultQueryOptions,
        ...request.adapterOptions,
        model: request.model,
        includePartialMessages: true,
        abortController: managedAbort.controller,
      };
      if (system) {
        queryOptions["systemPrompt"] = system;
      }
      if (request.maxTokens !== undefined) {
        queryOptions["maxTokens"] = request.maxTokens;
      }
      if (request.reasoningEffort !== undefined) {
        queryOptions["effort"] = request.reasoningEffort;
      }
      if (request.responseFormat?.type === "json_schema") {
        queryOptions["outputFormat"] = {
          type: "json_schema",
          schema: request.responseFormat.jsonSchema.schema,
        };
      }

      yield events.start({
        authMode: request.authMode ?? "sdk",
        requestId: request.metadata?.requestId,
      });

      sdkStream = sdk.query({ prompt, options: queryOptions });

      const onAbort = (): void => {
        void sdkStream?.interrupt?.();
      };
      managedAbort.signal.addEventListener("abort", onAbort, { once: true });

      try {
        for await (const msg of sdkStream) {
          if (managedAbort.signal.aborted) {
            yield events.error(managedAbort.toError(request.provider, request.model));
            return;
          }

          const msgType = msg["type"];

          if (msgType === "stream_event") {
            const rawEvent = msg["event"] as Record<string, unknown> | undefined;
            if (!rawEvent) {
              continue;
            }
            const rawType = rawEvent["type"];
            const index = typeof rawEvent["index"] === "number" ? rawEvent["index"] : 0;

            if (rawType === "message_start") {
              const messageObj = rawEvent["message"] as Record<string, unknown> | undefined;
              const patch = extractUsagePatch(messageObj?.["usage"]);
              if (patch) {
                usage = mergeUsage(usage, patch);
                yield events.usage(patch);
              }
            } else if (rawType === "content_block_start") {
              const block = rawEvent["content_block"] as Record<string, unknown> | undefined;
              if (block?.["type"] === "tool_use") {
                const id = typeof block["id"] === "string" ? block["id"] : `tool_${index}`;
                const name = typeof block["name"] === "string" ? block["name"] : "unknown";
                pendingTools.set(index, { id, name, argumentsJson: "" });
              }
            } else if (rawType === "content_block_delta") {
              const delta = rawEvent["delta"] as Record<string, unknown> | undefined;
              const deltaType = delta?.["type"];
              if (deltaType === "thinking_delta" && typeof delta?.["thinking"] === "string") {
                sawStreamDeltas = true;
                recordFirstToken();
                yield events.thinkingDelta(delta["thinking"], index);
              } else if (deltaType === "text_delta" && typeof delta?.["text"] === "string") {
                sawStreamDeltas = true;
                recordFirstToken();
                yield events.textDelta(delta["text"], index);
              } else if (
                deltaType === "input_json_delta" &&
                typeof delta?.["partial_json"] === "string"
              ) {
                sawStreamDeltas = true;
                recordFirstToken();
                const pending = pendingTools.get(index);
                if (pending) {
                  pending.argumentsJson += delta["partial_json"];
                  yield events.toolCallDelta({
                    index,
                    id: pending.id,
                    name: pending.name,
                    argumentsDelta: delta["partial_json"],
                  });
                }
              }
            } else if (rawType === "content_block_stop") {
              const pending = pendingTools.get(index);
              if (pending) {
                pendingTools.delete(index);
                const toolCall: ToolCall = {
                  id: pending.id,
                  name: pending.name,
                  argumentsJson: pending.argumentsJson || "{}",
                  arguments: safeParseJson(pending.argumentsJson || "{}"),
                };
                yield events.toolCall(toolCall, index);
              }
            } else if (rawType === "message_delta") {
              const delta = rawEvent["delta"] as Record<string, unknown> | undefined;
              if (delta?.["stop_reason"] !== undefined) {
                finishReason = mapStopReason(delta["stop_reason"]);
              }
              const patch = extractUsagePatch(rawEvent["usage"]);
              if (patch) {
                usage = mergeUsage(usage, patch);
                yield events.usage(patch);
              }
            }
          } else if (msgType === "assistant" && !sawStreamDeltas) {
            const messageObj = msg["message"] as Record<string, unknown> | undefined;
            const content = messageObj?.["content"];
            if (Array.isArray(content)) {
              for (let i = 0; i < content.length; i++) {
                const block = content[i] as Record<string, unknown> | undefined;
                if (!block) {
                  continue;
                }
                if (block["type"] === "thinking" && typeof block["thinking"] === "string") {
                  recordFirstToken();
                  yield events.thinkingDelta(block["thinking"], i);
                } else if (block["type"] === "text" && typeof block["text"] === "string") {
                  recordFirstToken();
                  yield events.textDelta(block["text"], i);
                } else if (block["type"] === "tool_use") {
                  recordFirstToken();
                  const inputVal = block["input"] ?? {};
                  const argumentsJson =
                    typeof inputVal === "string" ? inputVal : JSON.stringify(inputVal);
                  yield events.toolCall(
                    {
                      id: typeof block["id"] === "string" ? block["id"] : `tool_${i}`,
                      name: typeof block["name"] === "string" ? block["name"] : "unknown",
                      argumentsJson,
                      arguments: typeof inputVal === "string" ? safeParseJson(inputVal) : inputVal,
                    },
                    i,
                  );
                }
              }
            }
            const patch = extractUsagePatch(messageObj?.["usage"]);
            if (patch) {
              usage = mergeUsage(usage, patch);
              yield events.usage(patch);
            }
          } else if (msgType === "result") {
            const patch = extractUsagePatch(msg["usage"]) ?? {};
            const totalCostUsd =
              typeof msg["total_cost_usd"] === "number" ? msg["total_cost_usd"] : undefined;
            const mergedPatch: Partial<UsageMetrics> = {
              ...patch,
              ...(totalCostUsd !== undefined
                ? { costUsdMicros: usdToMicros(totalCostUsd) }
                : {}),
            };
            if (Object.keys(mergedPatch).length > 0) {
              usage = mergeUsage(usage, mergedPatch);
              yield events.usage(mergedPatch);
            }
            if (msg["is_error"] === true) {
              const errText =
                typeof msg["result"] === "string"
                  ? msg["result"]
                  : "Claude Agent SDK returned an error result";
              yield events.error(
                new GatewayClientError("upstream_error", errText, {
                  provider: request.provider,
                  model: request.model,
                }),
              );
              return;
            }
            if (msg["subtype"] !== undefined && finishReason === "stop") {
              const mapped = mapStopReason(msg["subtype"]);
              if (mapped !== "unknown") {
                finishReason = mapped;
              }
            }
          }
        }
      } finally {
        managedAbort.signal.removeEventListener("abort", onAbort);
      }

      if (managedAbort.signal.aborted) {
        yield events.error(managedAbort.toError(request.provider, request.model));
        return;
      }

      yield events.done({
        finishReason,
        usage,
        timing: {
          startedAtMs: events.startedAtMs,
          ttftMs,
          durationMs: events.elapsed(),
        },
      });
    } catch (error) {
      if (managedAbort.signal.aborted) {
        yield events.error(managedAbort.toError(request.provider, request.model));
        return;
      }
      yield events.error(
        normalizeError(error, { provider: request.provider, model: request.model }),
      );
    } finally {
      managedAbort.cleanup();
      await sdkStream?.close?.();
    }
  }
}
