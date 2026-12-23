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
  // Authorization / Proxy-Authorization headers (Bearer, Basic, Token, or bare)
  /(\b(?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic|token)\s+)?)\S+/gi,
  // API key header fragments
  /(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+/gi,
  // Bearer and Basic tokens
  /(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{6,}/gi,
  // Provider keys and OAuth tokens
  /(?:\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}|xai-[A-Za-z0-9._-]{4,}|ya29\.[A-Za-z0-9._-]+|aisg_[A-Za-z0-9._-]+|gh[oupsr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|oauth2?_[A-Za-z0-9._-]+|AIza[A-Za-z0-9_-]{10,})\b|\b1\/\/[A-Za-z0-9._-]{4,})/g,
];

/**
 * Expands raw secret values (such as API keys and auth headers) to also include
 * bare tokens extracted from `Bearer <X>`, `Basic <X>` (plus decoded credentials),
 * and `Token <X>` header values.
 */
export function collectSecretsWithBareTokens(
  rawValues: readonly (string | undefined)[],
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (value: string | undefined): void => {
    if (!value || value.length < 4 || seen.has(value)) {
      return;
    }
    seen.add(value);
    out.push(value);
  };

  for (const raw of rawValues) {
    if (!raw) {
      continue;
    }
    add(raw);
    const trimmed = raw.trim();
    add(trimmed);
    const schemeMatch = /^(bearer|basic|token)[\s:]+(.+)$/i.exec(trimmed);
    if (schemeMatch && schemeMatch[1] && schemeMatch[2]) {
      const scheme = schemeMatch[1].toLowerCase();
      const bare = schemeMatch[2].trim().replace(/^["']+|["']+$/g, "");
      add(bare);
      if (scheme === "basic" && /^[A-Za-z0-9+/=_-]{4,}$/.test(bare)) {
        try {
          const normalized = bare.replace(/-/g, "+").replace(/_/g, "/");
          const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
          const decoded = Buffer.from(padded, "base64").toString("utf8");
          add(decoded);
          const colonIdx = decoded.indexOf(":");
          if (colonIdx !== -1) {
            const password = decoded.slice(colonIdx + 1);
            if (password.length > 0) {
              add(password);
            } else if (colonIdx > 0) {
              add(decoded.slice(0, colonIdx));
            }
          }
        } catch {
          // Ignore malformed base64.
        }
      }
    }
  }
  out.sort((a, b) => b.length - a.length);
  return out;
}

const MAX_REDACT_REGEX_LENGTH = 65_536;

function redactUrlsLinear(input: string): string {
  if (!input.includes("://")) {
    return input;
  }
  return input.replace(/\S+/g, (token) => {
    const schemeIdx = token.indexOf("://");
    if (schemeIdx <= 0 || schemeIdx > 32) {
      return token;
    }
    const scheme = token.slice(0, schemeIdx);
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*$/.test(scheme)) {
      return token;
    }
    let out = token;
    const afterScheme = schemeIdx + 3;
    const slashIdx = out.indexOf("/", afterScheme);
    const queryIdx = out.indexOf("?", afterScheme);
    const hashIdx = out.indexOf("#", afterScheme);
    const authorityEnd = [slashIdx, queryIdx, hashIdx]
      .filter((i) => i !== -1)
      .reduce((min, i) => Math.min(min, i), out.length);
    const atIdx = out.lastIndexOf("@", authorityEnd - 1);
    if (atIdx >= afterScheme) {
      out = `${out.slice(0, afterScheme)}[REDACTED]${out.slice(atIdx)}`;
    }
    const qIdx = out.indexOf("?", afterScheme);
    if (qIdx !== -1) {
      const hIdx = out.indexOf("#", qIdx + 1);
      const qEnd = hIdx !== -1 ? hIdx : out.length;
      if (qEnd > qIdx + 1) {
        out = `${out.slice(0, qIdx + 1)}[REDACTED]${out.slice(qEnd)}`;
      }
    }
    return out;
  });
}

/**
 * Redacts credentials, URL userinfo/query, and explicit secret values from error text.
 */
export function redactSecrets(
  text: string,
  extraSecrets?: readonly (string | undefined)[],
): string {
  let result = text;
  if (extraSecrets && extraSecrets.length > 0) {
    for (const secret of collectSecretsWithBareTokens(extraSecrets)) {
      result = result.split(secret).join("[REDACTED]");
    }
  }
  result = redactUrlsLinear(result);
  // Cap regex scan length to bound CPU on oversized adversarial payloads.
  const suffix = result.length > MAX_REDACT_REGEX_LENGTH ? "…[TRUNCATED]" : "";
  if (result.length > MAX_REDACT_REGEX_LENGTH) {
    result = result.slice(0, MAX_REDACT_REGEX_LENGTH);
  }
  result = result.replace(
    /("(?:x-api-key|api[_-]?key|authorization)"\s*:\s*")[^"]+(")/gi,
    "$1[REDACTED]$2",
  );
  for (const pattern of SECRET_PATTERNS) {
    result = result.replace(pattern, (...args: string[]) => {
      // Preserve leading prefix capture group if present.
      const group1 = args[1];
      if (typeof group1 === "string" && args.length > 3) {
        return `${group1}[REDACTED]`;
      }
      return "[REDACTED]";
    });
  }
  return suffix ? `${result}${suffix}` : result;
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
