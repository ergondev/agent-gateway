import type { ProviderId } from "./contract.js";

export type GatewayErrorCode =
  | "oauth_direct_http_forbidden"
  | "cancelled"
  | "timeout"
  | "rate_limited"
  | "overload"
  | "auth_failed"
  | "provider_unavailable"
  | "invalid_request"
  | "upstream_error";

export interface GatewayClientErrorOptions {
  readonly provider?: ProviderId | string;
  readonly model?: string;
  readonly statusCode?: number;
  readonly retryable?: boolean;
  readonly cause?: unknown;
}

const RETRYABLE_DEFAULTS: Record<GatewayErrorCode, boolean> = {
  oauth_direct_http_forbidden: false,
  cancelled: false,
  timeout: true,
  rate_limited: true,
  overload: true,
  auth_failed: false,
  provider_unavailable: true,
  invalid_request: false,
  upstream_error: true,
};

export class GatewayClientError extends Error {
  readonly code: GatewayErrorCode;
  readonly provider?: ProviderId | string;
  readonly model?: string;
  readonly statusCode?: number;
  readonly retryable: boolean;

  constructor(
    code: GatewayErrorCode,
    message: string,
    options: GatewayClientErrorOptions = {},
  ) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "GatewayClientError";
    this.code = code;
    this.provider = options.provider;
    this.model = options.model;
    this.statusCode = options.statusCode;
    this.retryable = options.retryable ?? RETRYABLE_DEFAULTS[code];
  }
}

export function isGatewayClientError(value: unknown): value is GatewayClientError {
  return value instanceof GatewayClientError;
}

export function classifyHttpStatus(status: number): GatewayErrorCode {
  if (status === 401 || status === 403) {
    return "auth_failed";
  }
  if (status === 429) {
    return "rate_limited";
  }
  if (status === 503 || status === 529) {
    return "overload";
  }
  if (status === 408 || status === 504) {
    return "timeout";
  }
  if (status === 400 || status === 404 || status === 422) {
    return "invalid_request";
  }
  if (status >= 500) {
    return "upstream_error";
  }
  return "upstream_error";
}

const SECRET_PATTERNS: readonly RegExp[] = [
  // URLs with embedded user:pass@ credentials
  /([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/gi,
  // Authorization / API key header fragments
  /(\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer\s+)?)\S+/gi,
  /(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+/gi,
  // Bearer tokens
  /(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}/gi,
  // Provider keys and OAuth tokens
  /\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}|ya29\.[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|gh[oups]_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|AIza[A-Za-z0-9_-]{10,})\b/g,
];

/**
 * Redacts credentials, URL userinfo, and explicit secret values from error text.
 */
export function redactSecrets(
  text: string,
  extraSecrets?: readonly (string | undefined)[],
): string {
  let result = text;
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret && secret.length >= 4) {
        result = result.split(secret).join("[REDACTED]");
        const trimmed = secret.trim();
        if (trimmed.length >= 4 && trimmed !== secret) {
          result = result.split(trimmed).join("[REDACTED]");
        }
      }
    }
  }
  result = result.replace(
    /([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/gi,
    "$1[REDACTED]:[REDACTED]@",
  );
  for (let i = 1; i < SECRET_PATTERNS.length; i += 1) {
    const pattern = SECRET_PATTERNS[i]!;
    result = result.replace(pattern, (...args: string[]) => {
      // Preserve leading prefix capture group if present.
      const group1 = args[1];
      if (typeof group1 === "string" && args.length > 3) {
        return `${group1}[REDACTED]`;
      }
      return "[REDACTED]";
    });
  }
  return result;
}

export function normalizeError(
  error: unknown,
  context: {
    readonly provider?: ProviderId | string;
    readonly model?: string;
    readonly fallbackCode?: GatewayErrorCode;
    readonly secrets?: readonly (string | undefined)[];
  } = {},
): GatewayClientError {
  if (isGatewayClientError(error)) {
    const redacted = redactSecrets(error.message, context.secrets);
    if (redacted === error.message) {
      return error;
    }
    return new GatewayClientError(error.code, redacted, {
      provider: error.provider ?? context.provider,
      model: error.model ?? context.model,
      statusCode: error.statusCode,
      retryable: error.retryable,
    });
  }

  if (error instanceof Error) {
    const safeMessage = redactSecrets(error.message || "", context.secrets);
    if (error.name === "AbortError") {
      return new GatewayClientError("cancelled", safeMessage || "Request cancelled", {
        provider: context.provider,
        model: context.model,
      });
    }
    const lower = safeMessage.toLowerCase();
    if (lower.includes("rate limit") || lower.includes("429")) {
      return new GatewayClientError("rate_limited", safeMessage, {
        provider: context.provider,
        model: context.model,
      });
    }
    if (lower.includes("overload") || lower.includes("529")) {
      return new GatewayClientError("overload", safeMessage, {
        provider: context.provider,
        model: context.model,
      });
    }
    if (
      lower.includes("unauthorized") ||
      lower.includes("authentication") ||
      lower.includes("invalid api key")
    ) {
      return new GatewayClientError("auth_failed", safeMessage, {
        provider: context.provider,
        model: context.model,
      });
    }
    if (lower.includes("timeout") || lower.includes("timed out")) {
      return new GatewayClientError("timeout", safeMessage, {
        provider: context.provider,
        model: context.model,
      });
    }
    return new GatewayClientError(
      context.fallbackCode ?? "upstream_error",
      safeMessage || "Upstream provider error",
      {
        provider: context.provider,
        model: context.model,
      },
    );
  }

  return new GatewayClientError(
    context.fallbackCode ?? "upstream_error",
    typeof error === "string" ? redactSecrets(error, context.secrets) : "Unknown upstream error",
    {
      provider: context.provider,
      model: context.model,
    },
  );
}
