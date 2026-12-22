import type {
  AuthMode,
  ClockFn,
  FinishReason,
  ProviderId,
  TimingMetrics,
  ToolCall,
  UsageMetrics,
} from "./contract.js";
import type { GatewayClientError } from "./errors.js";

export interface StreamEventBase {
  readonly timestampMs: number;
  readonly elapsedMs: number;
  readonly provider: ProviderId;
  readonly model: string;
}

export interface StartEvent extends StreamEventBase {
  readonly type: "start";
  readonly authMode?: AuthMode;
  readonly requestId?: string;
}

export interface ThinkingDeltaEvent extends StreamEventBase {
  readonly type: "thinking_delta";
  readonly delta: string;
  readonly index?: number;
}

export interface TextDeltaEvent extends StreamEventBase {
  readonly type: "text_delta";
  readonly delta: string;
  readonly index?: number;
}

export interface ToolCallDeltaEvent extends StreamEventBase {
  readonly type: "tool_call_delta";
  readonly index: number;
  readonly id?: string;
  readonly name?: string;
  readonly argumentsDelta: string;
}

export interface ToolCallEvent extends StreamEventBase {
  readonly type: "tool_call";
  readonly toolCall: ToolCall;
  readonly index?: number;
}

export interface UsageEvent extends StreamEventBase {
  readonly type: "usage";
  readonly usage: Partial<UsageMetrics>;
}

export interface DoneEvent extends StreamEventBase {
  readonly type: "done";
  readonly finishReason: FinishReason;
  readonly usage?: UsageMetrics;
  readonly timing?: TimingMetrics;
}

export interface ErrorEvent extends StreamEventBase {
  readonly type: "error";
  readonly error: GatewayClientError;
}

export type StreamEvent =
  | StartEvent
  | ThinkingDeltaEvent
  | TextDeltaEvent
  | ToolCallDeltaEvent
  | ToolCallEvent
  | UsageEvent
  | DoneEvent
  | ErrorEvent;

export interface EventFactory {
  readonly startedAtMs: number;
  readonly now: () => number;
  readonly elapsed: () => number;
  base(): StreamEventBase;
  start(extra?: { readonly authMode?: AuthMode; readonly requestId?: string }): StartEvent;
  thinkingDelta(delta: string, index?: number): ThinkingDeltaEvent;
  textDelta(delta: string, index?: number): TextDeltaEvent;
  toolCallDelta(payload: {
    readonly index: number;
    readonly id?: string;
    readonly name?: string;
    readonly argumentsDelta: string;
  }): ToolCallDeltaEvent;
  toolCall(toolCall: ToolCall, index?: number): ToolCallEvent;
  usage(usage: Partial<UsageMetrics>): UsageEvent;
  done(payload: {
    readonly finishReason: FinishReason;
    readonly usage?: UsageMetrics;
    readonly timing?: TimingMetrics;
  }): DoneEvent;
  error(error: GatewayClientError): ErrorEvent;
}

export function createEventFactory(
  provider: ProviderId,
  model: string,
  clock: ClockFn = Date.now,
): EventFactory {
  const startedAtMs = clock();

  const base = (): StreamEventBase => {
    const timestampMs = clock();
    return {
      timestampMs,
      elapsedMs: Math.max(0, timestampMs - startedAtMs),
      provider,
      model,
    };
  };

  return {
    startedAtMs,
    now: clock,
    elapsed: () => Math.max(0, clock() - startedAtMs),
    base,
    start(extra) {
      return {
        type: "start",
        ...base(),
        ...(extra?.authMode !== undefined ? { authMode: extra.authMode } : {}),
        ...(extra?.requestId !== undefined ? { requestId: extra.requestId } : {}),
      };
    },
    thinkingDelta(delta, index) {
      return {
        type: "thinking_delta",
        ...base(),
        delta,
        ...(index !== undefined ? { index } : {}),
      };
    },
    textDelta(delta, index) {
      return {
        type: "text_delta",
        ...base(),
        delta,
        ...(index !== undefined ? { index } : {}),
      };
    },
    toolCallDelta(payload) {
      return {
        type: "tool_call_delta",
        ...base(),
        index: payload.index,
        argumentsDelta: payload.argumentsDelta,
        ...(payload.id !== undefined ? { id: payload.id } : {}),
        ...(payload.name !== undefined ? { name: payload.name } : {}),
      };
    },
    toolCall(toolCall, index) {
      return {
        type: "tool_call",
        ...base(),
        toolCall,
        ...(index !== undefined ? { index } : {}),
      };
    },
    usage(usage) {
      return {
        type: "usage",
        ...base(),
        usage,
      };
    },
    done(payload) {
      return {
        type: "done",
        ...base(),
        finishReason: payload.finishReason,
        ...(payload.usage !== undefined ? { usage: payload.usage } : {}),
        ...(payload.timing !== undefined ? { timing: payload.timing } : {}),
      };
    },
    error(error) {
      return {
        type: "error",
        ...base(),
        error,
      };
    },
  };
}
