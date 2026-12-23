import type { ProviderId } from "../contract.js";
import { GatewayClientError } from "../errors.js";

export interface ManagedAbortController {
  readonly controller: AbortController;
  readonly signal: AbortSignal;
  readonly isTimedOut: () => boolean;
  readonly isCancelled: () => boolean;
  toError(provider?: ProviderId | string, model?: string): GatewayClientError;
  cleanup(): void;
}

export function createRequestAbortController(
  externalSignal?: AbortSignal,
  timeoutMs?: number,
): ManagedAbortController {
  const controller = new AbortController();
  let timedOut = false;
  let cancelled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const onExternalAbort = (): void => {
    cancelled = true;
    if (!controller.signal.aborted) {
      controller.abort(externalSignal?.reason ?? new Error("Request cancelled"));
    }
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  if (timeoutMs !== undefined && timeoutMs > 0 && !controller.signal.aborted) {
    timer = setTimeout(() => {
      timedOut = true;
      if (!controller.signal.aborted) {
        controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);
    if (typeof timer === "object" && timer !== null && "unref" in timer) {
      (timer as { unref?: () => void }).unref?.();
    }
  }

  const cleanup = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  };

  const toError = (provider?: ProviderId | string, model?: string): GatewayClientError => {
    if (timedOut) {
      return new GatewayClientError(
        "timeout",
        `Request timed out after ${timeoutMs ?? 0}ms`,
        { provider, model },
      );
    }
    return new GatewayClientError("cancelled", "Request cancelled by AbortSignal", {
      provider,
      model,
    });
  };

  return {
    controller,
    signal: controller.signal,
    isTimedOut: () => timedOut,
    isCancelled: () => cancelled || (!timedOut && controller.signal.aborted),
    toError,
    cleanup,
  };
}
