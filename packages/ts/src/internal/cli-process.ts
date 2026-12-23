import {
  spawn as nodeSpawn,
  type ChildProcessWithoutNullStreams,
  type SpawnOptionsWithoutStdio,
} from "node:child_process";
import type {
  FinishReason,
  InferenceRequest,
  ProviderId,
  ToolCall,
  UsageMetrics,
} from "../contract.js";
import {
  collectSecretsWithBareTokens,
  GatewayClientError,
  normalizeError,
  redactSecrets,
} from "../errors.js";
import type { EventFactory, StreamEvent } from "../events.js";
import type { ManagedAbortController } from "./abort.js";
import { safeParseJson } from "./messages.js";
import { emptyUsage, mergeUsage, usdToMicros } from "./usage.js";

export type SpawnFn = (
  command: string,
  args: readonly string[],
  options: SpawnOptionsWithoutStdio,
) => ChildProcessWithoutNullStreams;

export interface CliStreamOptions {
  readonly binary: string;
  readonly argv: readonly string[];
  readonly stdinText?: string;
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly inheritProcessEnv?: boolean;
  readonly killGraceMs?: number;
  readonly maxLineBytes?: number;
  readonly maxStderrBytes?: number;
  readonly spawn?: SpawnFn;
  readonly provider: ProviderId;
  readonly model: string;
  readonly authMode?: "cli";
  readonly requestId?: string;
  readonly events: EventFactory;
  readonly managedAbort: ManagedAbortController;
}

const DEFAULT_MAX_LINE_BYTES = 1_048_576;
const DEFAULT_MAX_STDERR_BYTES = 65_536;

export const ALLOWED_CLI_REASONING_EFFORTS = new Set([
  "low",
  "medium",
  "high",
  "xhigh",
  "none",
]);

/**
 * Validates CLI request arguments (`model`, `reasoningEffort`, `maxTokens`)
 * to prevent flag injection or malformed numeric parameters.
 */
export function validateCliRequestArgs(request: InferenceRequest): {
  readonly model: string;
  readonly reasoningEffort?: string;
  readonly maxTokens?: number;
} {
  const model = request.model.trim();
  if (!model || model.startsWith("-") || /[\x00-\x1f\x7f]/.test(model)) {
    throw new GatewayClientError(
      "invalid_request",
      "InferenceRequest.model must not start with '-' or contain control characters",
      { provider: request.provider, model: request.model },
    );
  }

  let validatedEffort: string | undefined;
  if (request.reasoningEffort !== undefined) {
    if (
      typeof request.reasoningEffort !== "string" ||
      !ALLOWED_CLI_REASONING_EFFORTS.has(request.reasoningEffort)
    ) {
      throw new GatewayClientError(
        "invalid_request",
        `InferenceRequest.reasoningEffort must be one of: low, medium, high, xhigh, none`,
        { provider: request.provider, model: request.model },
      );
    }
    validatedEffort = request.reasoningEffort;
  }

  let validatedMaxTokens: number | undefined;
  if (request.maxTokens !== undefined) {
    if (
      typeof request.maxTokens !== "number" ||
      !Number.isSafeInteger(request.maxTokens) ||
      request.maxTokens <= 0
    ) {
      throw new GatewayClientError(
        "invalid_request",
        "InferenceRequest.maxTokens must be a positive integer",
        { provider: request.provider, model: request.model },
      );
    }
    validatedMaxTokens = request.maxTokens;
  }

  return {
    model,
    reasoningEffort: validatedEffort,
    maxTokens: validatedMaxTokens,
  };
}

const SAFE_BASE_ENV_KEYS = new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "LANG",
  "TMPDIR",
  "TEMP",
  "TMP",
  "TZ",
  "NO_COLOR",
  "COLORTERM",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "SYSTEMROOT",
  "COMSPEC",
  "APPDATA",
  "LOCALAPPDATA",
  "USERPROFILE",
]);

function buildChildEnv(
  overrides: NodeJS.ProcessEnv | undefined,
  inheritProcessEnv: boolean,
): NodeJS.ProcessEnv {
  const result: NodeJS.ProcessEnv = {};
  if (inheritProcessEnv) {
    Object.assign(result, process.env);
  } else {
    for (const [key, value] of Object.entries(process.env)) {
      if (
        value !== undefined &&
        (SAFE_BASE_ENV_KEYS.has(key) || key.startsWith("LC_") || key.startsWith("XDG_"))
      ) {
        result[key] = value;
      }
    }
  }
  if (overrides) {
    for (const [key, value] of Object.entries(overrides)) {
      if (value === undefined) {
        delete result[key];
      } else {
        result[key] = value;
      }
    }
  }
  return result;
}

function parseJsonLine(line: string): Record<string, unknown> | undefined {
  const trimmed = line.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function extractCliUsage(raw: unknown): Partial<UsageMetrics> | undefined {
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
    costUsdMicros?: number;
  } = {};

  const inputTokens = u["inputTokens"] ?? u["input_tokens"] ?? u["prompt_tokens"];
  const outputTokens = u["outputTokens"] ?? u["output_tokens"] ?? u["completion_tokens"];
  const reasoningTokens = u["reasoningTokens"] ?? u["reasoning_tokens"] ?? u["thoughts_tokens"];
  const cacheReadTokens =
    u["cacheReadTokens"] ?? u["cache_read_tokens"] ?? u["cached_tokens"];
  const cacheWriteTokens = u["cacheWriteTokens"] ?? u["cache_write_tokens"];
  const costUsdMicros = u["costUsdMicros"] ?? u["cost_usd_micros"];
  const costUsd = u["costUsd"] ?? u["cost_usd"] ?? u["total_cost_usd"];

  if (typeof inputTokens === "number") patch.inputTokens = inputTokens;
  if (typeof outputTokens === "number") patch.outputTokens = outputTokens;
  if (typeof reasoningTokens === "number") patch.reasoningTokens = reasoningTokens;
  if (typeof cacheReadTokens === "number") patch.cacheReadTokens = cacheReadTokens;
  if (typeof cacheWriteTokens === "number") patch.cacheWriteTokens = cacheWriteTokens;
  if (typeof costUsdMicros === "number") {
    patch.costUsdMicros = costUsdMicros;
  } else if (typeof costUsd === "number") {
    patch.costUsdMicros = usdToMicros(costUsd);
  }

  return Object.keys(patch).length > 0 ? patch : undefined;
}

export async function* streamCliProcess(
  opts: CliStreamOptions,
): AsyncGenerator<StreamEvent, void, undefined> {
  const {
    binary,
    argv,
    stdinText,
    cwd,
    env,
    inheritProcessEnv = false,
    killGraceMs = 3_000,
    maxLineBytes = DEFAULT_MAX_LINE_BYTES,
    maxStderrBytes = DEFAULT_MAX_STDERR_BYTES,
    provider,
    model,
    events,
    managedAbort,
  } = opts;
  const spawnImpl: SpawnFn = opts.spawn ?? ((cmd, args, options) => nodeSpawn(cmd, [...args], options));
  const envSecrets = env ? collectSecretsWithBareTokens(Object.values(env)) : [];

  if (managedAbort.signal.aborted) {
    yield events.error(managedAbort.toError(provider, model));
    return;
  }

  let ttftMs: number | null = null;
  const recordFirstToken = (): void => {
    if (ttftMs === null) {
      ttftMs = events.elapsed();
    }
  };

  let usage: UsageMetrics = emptyUsage();
  let finishReason: FinishReason = "stop";
  let child: ChildProcessWithoutNullStreams;
  const useProcessGroup = process.platform !== "win32";

  try {
    child = spawnImpl(binary, argv, {
      cwd,
      env: buildChildEnv(env, inheritProcessEnv),
      shell: false,
      stdio: "pipe",
      ...(useProcessGroup ? { detached: true } : {}),
    });
  } catch (error) {
    yield events.error(
      new GatewayClientError(
        "provider_unavailable",
        redactSecrets(
          `Failed to spawn "${binary}": ${error instanceof Error ? error.message : String(error)}`,
          envSecrets,
        ),
        { provider, model },
      ),
    );
    return;
  }

  const stderrChunks: string[] = [];
  let stderrBytes = 0;
  let stderrTruncated = false;
  child.stderr.on("data", (chunk: Buffer | string) => {
    if (stderrTruncated) {
      return;
    }
    const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
    if (stderrBytes + text.length > maxStderrBytes) {
      const remaining = Math.max(0, maxStderrBytes - stderrBytes);
      if (remaining > 0) {
        stderrChunks.push(text.slice(0, remaining));
      }
      stderrChunks.push("... [truncated]");
      stderrBytes = maxStderrBytes;
      stderrTruncated = true;
      return;
    }
    stderrChunks.push(text);
    stderrBytes += text.length;
  });

  // Prevent unhandled EPIPE / ERR_STREAM_DESTROYED crashes if the child exits before reading stdin.
  child.stdin.on("error", () => {
    // Expected when the CLI exits early before consuming stdin.
  });

  let killTimer: ReturnType<typeof setTimeout> | undefined;
  let exited = false;

  let spawnError: Error | undefined;
  const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
    (resolve) => {
      child.once("error", (err) => {
        spawnError = err;
        exited = true;
        resolve({ code: null, signal: null });
      });
      child.once("close", (code, sig) => {
        exited = true;
        resolve({ code, signal: sig });
      });
    },
  );

  const sendSignal = (sig: NodeJS.Signals): void => {
    if (useProcessGroup && typeof child.pid === "number" && child.pid > 0) {
      try {
        process.kill(-child.pid, sig);
        return;
      } catch {
        // Fall through to direct child.kill() if process group does not exist (e.g. mocked spawn).
      }
    }
    try {
      child.kill(sig);
    } catch {
      // Ignore if process already exited.
    }
  };

  const destroyPipes = (): void => {
    try {
      if (!child.stdin.destroyed) child.stdin.destroy();
    } catch {
      // Ignore.
    }
    try {
      if (!child.stdout.destroyed) child.stdout.destroy();
    } catch {
      // Ignore.
    }
    try {
      if (!child.stderr.destroyed) child.stderr.destroy();
    } catch {
      // Ignore.
    }
  };

  const terminateChild = (forceDestroyPipes = false): void => {
    if (forceDestroyPipes) {
      destroyPipes();
    }
    if (exited) {
      return;
    }
    sendSignal("SIGTERM");
    if (killTimer === undefined) {
      killTimer = setTimeout(() => {
        if (!exited) {
          sendSignal("SIGKILL");
        }
      }, killGraceMs);
      if (typeof killTimer === "object" && killTimer !== null && "unref" in killTimer) {
        (killTimer as { unref?: () => void }).unref?.();
      }
    }
  };

  const onAbort = (): void => {
    terminateChild(true);
  };
  managedAbort.signal.addEventListener("abort", onAbort, { once: true });

  let buffer = "";
  let searchStart = 0;
  let emittedError = false;

  const processLine = function* (line: string): Generator<StreamEvent, boolean, undefined> {
    if (line.length === 0) {
      return false;
    }
    const json = parseJsonLine(line);
    if (!json) {
      recordFirstToken();
      yield events.textDelta(`${line}\n`);
      return false;
    }

    const type = typeof json["type"] === "string" ? json["type"] : undefined;

    if (
      type === "thinking_delta" ||
      type === "thinking" ||
      type === "reasoning_delta" ||
      type === "reasoning"
    ) {
      const text =
        typeof json["delta"] === "string"
          ? json["delta"]
          : typeof json["thinking"] === "string"
            ? json["thinking"]
            : typeof json["text"] === "string"
              ? json["text"]
              : "";
      if (text.length > 0) {
        recordFirstToken();
        yield events.thinkingDelta(text);
      }
      return false;
    }

    if (
      type === "text_delta" ||
      type === "text" ||
      type === "content_delta" ||
      type === "assistant_delta" ||
      type === "message"
    ) {
      const text =
        typeof json["delta"] === "string"
          ? json["delta"]
          : typeof json["text"] === "string"
            ? json["text"]
            : typeof json["content"] === "string"
              ? json["content"]
              : "";
      if (text.length > 0) {
        recordFirstToken();
        yield events.textDelta(text);
      }
      return false;
    }

    if (type === "tool_call") {
      recordFirstToken();
      const rawArgs = json["arguments"] ?? json["input"] ?? {};
      const argumentsJson =
        typeof rawArgs === "string" ? rawArgs : JSON.stringify(rawArgs);
      const toolCall: ToolCall = {
        id: typeof json["id"] === "string" ? json["id"] : `tool_${events.elapsed()}`,
        name: typeof json["name"] === "string" ? json["name"] : "unknown",
        argumentsJson,
        arguments: typeof rawArgs === "string" ? safeParseJson(rawArgs) : rawArgs,
      };
      yield events.toolCall(toolCall);
      return false;
    }

    if (type === "usage") {
      const patch = extractCliUsage(json["usage"] ?? json);
      if (patch) {
        usage = mergeUsage(usage, patch);
        yield events.usage(patch);
      }
      return false;
    }

    if (type === "done" || type === "result") {
      const patch = extractCliUsage(json["usage"]);
      if (patch) {
        usage = mergeUsage(usage, patch);
        yield events.usage(patch);
      }
      if (typeof json["text"] === "string" && json["text"].length > 0) {
        recordFirstToken();
        yield events.textDelta(json["text"]);
      }
      if (typeof json["finishReason"] === "string") {
        finishReason = json["finishReason"] as FinishReason;
      }
      return false;
    }

    if (type === "error") {
      const msg =
        typeof json["message"] === "string"
          ? json["message"]
          : typeof json["error"] === "string"
            ? json["error"]
            : `${binary} CLI emitted an error event`;
      emittedError = true;
      yield events.error(normalizeError(new Error(msg), { provider, model, secrets: envSecrets }));
      return true;
    }

    // Generic fallback for JSON objects with text/content field
    if (typeof json["text"] === "string" && json["text"].length > 0) {
      recordFirstToken();
      yield events.textDelta(json["text"]);
    } else if (typeof json["content"] === "string" && json["content"].length > 0) {
      recordFirstToken();
      yield events.textDelta(json["content"]);
    }

    return false;
  };

  try {
    yield events.start({
      authMode: opts.authMode ?? "cli",
      requestId: opts.requestId,
    });

    if (managedAbort.signal.aborted) {
      terminateChild(true);
      yield events.error(managedAbort.toError(provider, model));
      return;
    }

    if (!child.stdin.destroyed && child.stdin.writable) {
      if (stdinText !== undefined) {
        child.stdin.write(stdinText);
      }
      child.stdin.end();
    }

    for await (const chunk of child.stdout) {
      if (managedAbort.signal.aborted) {
        terminateChild(true);
        yield events.error(managedAbort.toError(provider, model));
        return;
      }
      buffer += typeof chunk === "string" ? chunk : (chunk as Buffer).toString("utf8");

      let newlineIdx = buffer.indexOf("\n", Math.max(0, searchStart));
      if (newlineIdx === -1) {
        searchStart = buffer.length;
        if (buffer.length > maxLineBytes) {
          terminateChild(true);
          yield events.error(
            new GatewayClientError(
              "upstream_error",
              `"${binary}" stdout line exceeded maximum allowed size (${maxLineBytes} bytes)`,
              { provider, model },
            ),
          );
          return;
        }
        continue;
      }

      let cursor = 0;
      while (newlineIdx !== -1) {
        if (newlineIdx - cursor > maxLineBytes) {
          terminateChild(true);
          yield events.error(
            new GatewayClientError(
              "upstream_error",
              `"${binary}" stdout line exceeded maximum allowed size (${maxLineBytes} bytes)`,
              { provider, model },
            ),
          );
          return;
        }
        let line = buffer.slice(cursor, newlineIdx);
        cursor = newlineIdx + 1;
        if (line.endsWith("\r")) {
          line = line.slice(0, -1);
        }
        const gen = processLine(line);
        let step = gen.next();
        while (!step.done) {
          yield step.value;
          step = gen.next();
        }
        if (step.value) {
          terminateChild(true);
          return;
        }
        newlineIdx = buffer.indexOf("\n", cursor);
      }
      buffer = cursor < buffer.length ? buffer.slice(cursor) : "";
      searchStart = buffer.length;
    }

    if (managedAbort.signal.aborted) {
      terminateChild(true);
      yield events.error(managedAbort.toError(provider, model));
      return;
    }

    if (buffer.length > 0 && !emittedError) {
      const trailing = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
      const gen = processLine(trailing);
      let step = gen.next();
      while (!step.done) {
        yield step.value;
        step = gen.next();
      }
      if (step.value) {
        return;
      }
    }

    const exitResult = await exitPromise;

    if (managedAbort.signal.aborted) {
      yield events.error(managedAbort.toError(provider, model));
      return;
    }

    if (spawnError) {
      yield events.error(
        new GatewayClientError(
          "provider_unavailable",
          redactSecrets(`Failed to run "${binary}" CLI: ${spawnError.message}`, envSecrets),
          { provider, model },
        ),
      );
      return;
    }

    if (emittedError) {
      return;
    }

    if (exitResult.code !== 0) {
      const stderrText = redactSecrets(stderrChunks.join("").trim(), envSecrets);
      yield events.error(
        normalizeError(
          new Error(
            stderrText ||
              `"${binary}" exited with code ${exitResult.code ?? "null"} (signal: ${exitResult.signal ?? "none"})`,
          ),
          { provider, model, secrets: envSecrets },
        ),
      );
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
  } catch (err) {
    if (managedAbort.signal.aborted) {
      yield events.error(managedAbort.toError(provider, model));
      return;
    }
    yield events.error(normalizeError(err, { provider, model, secrets: envSecrets }));
  } finally {
    if (killTimer !== undefined) {
      clearTimeout(killTimer);
      killTimer = undefined;
    }
    managedAbort.signal.removeEventListener("abort", onAbort);
    if (!exited) {
      terminateChild(true);
    }
  }
}
