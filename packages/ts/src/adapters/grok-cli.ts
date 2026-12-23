import type {
  AuthMode,
  ClockFn,
  GatewayAdapter,
  InferenceRequest,
  ProviderId,
} from "../contract.js";
import { GatewayClientError } from "../errors.js";
import { createEventFactory, type StreamEvent } from "../events.js";
import { createRequestAbortController } from "../internal/abort.js";
import { streamCliProcess, type SpawnFn } from "../internal/cli-process.js";
import {
  buildSinglePrompt,
  validateInferenceRequest,
} from "../internal/messages.js";

export interface GrokCliAdapterOptions {
  /** Path or binary name for unmodified `grok` CLI (default: "grok"). */
  readonly binary?: string;
  /** Extra CLI arguments prepended to argv array. */
  readonly extraArgs?: readonly string[];
  /** Working directory for the child process. */
  readonly cwd?: string;
  /** Optional environment overrides merged over a minimal safe base environment. */
  readonly env?: NodeJS.ProcessEnv;
  /** Inherit full process.env instead of the minimal safe allowlist (default: false). */
  readonly inheritProcessEnv?: boolean;
  /** Grace period in ms between SIGTERM and SIGKILL on abort. */
  readonly killGraceMs?: number;
  /** Maximum stdout line size in bytes (default: 1 MiB). */
  readonly maxLineBytes?: number;
  /** Maximum captured stderr size in bytes (default: 64 KiB). */
  readonly maxStderrBytes?: number;
  /** Injectable spawn implementation for deterministic tests. */
  readonly spawn?: SpawnFn;
  /** Injectable clock for deterministic timing tests. */
  readonly clock?: ClockFn;
}

/**
 * Unmodified official `grok` CLI adapter using child_process.spawn with argv array only.
 * Zero shell interpolation (`shell: false`).
 */
export class GrokCliAdapter implements GatewayAdapter {
  readonly name = "grok-cli";
  readonly supportedProviders: readonly ProviderId[] = ["grok"];
  readonly supportedAuthModes: readonly AuthMode[] = ["cli"];

  private readonly options: GrokCliAdapterOptions;

  constructor(options: GrokCliAdapterOptions = {}) {
    this.options = options;
  }

  buildArgs(request: InferenceRequest): readonly string[] {
    const model = request.model.trim();
    if (model.startsWith("-") || /[\r\n\0]/.test(model)) {
      throw new GatewayClientError(
        "invalid_request",
        "InferenceRequest.model must not start with '-' or contain control characters",
        { provider: request.provider, model: request.model },
      );
    }
    const args: string[] = [
      ...(this.options.extraArgs ?? []),
      "--model",
      model,
      "--stream",
      "--output-format",
      "jsonl",
    ];
    if (request.reasoningEffort) {
      args.push("--reasoning-effort", request.reasoningEffort);
    }
    if (request.maxTokens !== undefined) {
      args.push("--max-tokens", String(request.maxTokens));
    }
    return args;
  }

  async *stream(request: InferenceRequest): AsyncIterable<StreamEvent> {
    validateInferenceRequest(request);
    const events = createEventFactory(request.provider, request.model, this.options.clock);
    const managedAbort = createRequestAbortController(request.signal, request.timeoutMs);

    try {
      const prompt = buildSinglePrompt(request);
      const argv = this.buildArgs(request);

      yield* streamCliProcess({
        binary: this.options.binary ?? "grok",
        argv,
        stdinText: prompt,
        cwd: this.options.cwd,
        env: this.options.env,
        inheritProcessEnv: this.options.inheritProcessEnv,
        killGraceMs: this.options.killGraceMs,
        maxLineBytes: this.options.maxLineBytes,
        maxStderrBytes: this.options.maxStderrBytes,
        spawn: this.options.spawn,
        provider: request.provider,
        model: request.model,
        authMode: "cli",
        requestId: request.metadata?.requestId,
        events,
        managedAbort,
      });
    } finally {
      managedAbort.cleanup();
    }
  }
}
