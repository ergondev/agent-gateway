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
import {
  classifyHttpStatus,
  collectSecretsWithBareTokens,
  GatewayClientError,
  type GatewayErrorCode,
  normalizeError,
  redactSecrets,
} from "../errors.js";
import { createEventFactory, type StreamEvent } from "../events.js";
import { createRequestAbortController } from "../internal/abort.js";
import {
  contentToPlainText,
  normalizeMessages,
  safeParseJson,
  validateInferenceRequest,
} from "../internal/messages.js";
import { assertDirectHttpAllowed } from "../internal/oauth-guard.js";
import { parseSseStream } from "../internal/sse.js";
import {
  computeCostUsdMicros,
  emptyUsage,
  mergeUsage,
  type ModelPricing,
} from "../internal/usage.js";

export type HttpProtocolDialect = "openai" | "anthropic" | "gemini";

export interface HttpProviderEndpointConfig {
  readonly baseUrl?: string;
  readonly apiKey?: string;
  readonly dialect?: HttpProtocolDialect;
  readonly headers?: Readonly<Record<string, string>>;
  readonly credentialType?: "api_key" | "local" | "none" | "oauth" | string;
  readonly anthropicVersion?: string;
  /** Explicitly mark this endpoint as an agent-gateway instance so `x-gateway-*` attribution headers are sent. Default: false. */
  readonly isGateway?: boolean;
}

export interface HttpApiAdapterOptions {
  /** Per-provider endpoint & API key configuration. */
  readonly providers?: Partial<Record<ProviderId, HttpProviderEndpointConfig>>;
  /** Optional default endpoint config when not specified per provider. */
  readonly defaultBaseUrl?: string;
  readonly defaultApiKey?: string;
  readonly defaultDialect?: HttpProtocolDialect;
  readonly defaultHeaders?: Readonly<Record<string, string>>;
  /** Explicitly mark `defaultBaseUrl` as an agent-gateway instance so `x-gateway-*` attribution headers are sent. Default: false. */
  readonly defaultIsGateway?: boolean;
  /** Optional per-model pricing map for costUsdMicros calculation. */
  readonly pricing?: Readonly<Record<string, ModelPricing>>;
  /**
   * DANGEROUS OVERRIDE: Allows direct HTTP requests with OAuth tokens or authMode "oauth".
   * Default: false (hard P0 OAuth guard active).
   */
  readonly unsafeAllowOAuthDirectHttp?: boolean;
  /**
   * Allow per-request `adapterOptions.baseUrl` overrides (default: false).
   * Even when true, configured API keys are never forwarded to a different origin,
   * and cloud metadata hosts are blocked.
   */
  readonly allowPerRequestBaseUrl?: boolean;
  /** Maximum bytes allowed for a single SSE line (default: 1 MiB). */
  readonly maxLineBytes?: number;
  /** Maximum bytes allowed for a single SSE event payload (default: 4 MiB). */
  readonly maxEventBytes?: number;
  /** Maximum bytes read from an HTTP error response body (default: 8 KiB). */
  readonly maxErrorBodyBytes?: number;
  /** Injectable fetch implementation for deterministic unit tests. */
  readonly fetch?: typeof globalThis.fetch;
  /** Injectable clock for deterministic timing tests. */
  readonly clock?: ClockFn;
}

interface ResolvedEndpoint {
  readonly baseUrl: string;
  readonly dialect: HttpProtocolDialect;
  readonly apiKey?: string;
  readonly headers: Record<string, string>;
  readonly credentialTypes: readonly (string | undefined)[];
  readonly overrideAuthModes: readonly (string | undefined)[];
  readonly anthropicVersion: string;
  readonly isGateway: boolean;
}

const MAX_ATTRIBUTION_HEADER_BYTES = 128;
const ALLOWED_ATTRIBUTION_RE = /^[A-Za-z0-9._:/-]+$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function validateAttributionHeaderValue(
  headerName: string,
  rawValue: string,
  provider: ProviderId,
  model: string,
): string | undefined {
  if (CONTROL_CHAR_RE.test(rawValue)) {
    throw new GatewayClientError(
      "invalid_request",
      `Invalid attribution header "${headerName}": contains forbidden control or newline character`,
      { provider, model },
    );
  }
  const trimmed = rawValue.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (new TextEncoder().encode(trimmed).byteLength > MAX_ATTRIBUTION_HEADER_BYTES) {
    throw new GatewayClientError(
      "invalid_request",
      `Invalid attribution header "${headerName}": exceeds max length of ${MAX_ATTRIBUTION_HEADER_BYTES} bytes`,
      { provider, model },
    );
  }
  if (!ALLOWED_ATTRIBUTION_RE.test(trimmed)) {
    throw new GatewayClientError(
      "invalid_request",
      `Invalid attribution header "${headerName}": may only contain printable ASCII slug characters [A-Za-z0-9._:/-]`,
      { provider, model },
    );
  }
  return trimmed;
}

const DEFAULT_MAX_ERROR_BODY_BYTES = 8_192;
const BLOCKED_METADATA_DOMAINS = new Set([
  "metadata",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.tencentyun.com",
]);

function parseIpv4Part(part: string): number | undefined {
  if (!part) {
    return undefined;
  }
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    const val = Number.parseInt(part.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : undefined;
  }
  if (/^0[0-7]+$/.test(part)) {
    const val = Number.parseInt(part.slice(1), 8);
    return Number.isSafeInteger(val) && val >= 0 ? val : undefined;
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
    const val = Number.parseInt(part, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : undefined;
  }
  return undefined;
}

function parseIpv4Loose(host: string): readonly [number, number, number, number] | undefined {
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) {
    return undefined;
  }
  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === undefined) {
      return undefined;
    }
    nums.push(parsed);
  }
  if (nums.length === 1) {
    const n = nums[0]!;
    if (n > 0xffffffff) return undefined;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }
  if (nums.length === 2) {
    const [a, b] = nums as [number, number];
    if (a > 0xff || b > 0xffffff) return undefined;
    return [a, (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff];
  }
  if (nums.length === 3) {
    const [a, b, c] = nums as [number, number, number];
    if (a > 0xff || b > 0xff || c > 0xffff) return undefined;
    return [a, b, (c >>> 8) & 0xff, c & 0xff];
  }
  const [a, b, c, d] = nums as [number, number, number, number];
  if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return undefined;
  return [a, b, c, d];
}

function isBlockedMetadataIpv4(octets: readonly [number, number, number, number]): boolean {
  const [a, b, c, d] = octets;
  // 169.254.0.0/16: AWS/GCP/Azure IMDS (169.254.169.254), ECS (169.254.170.2), EKS Pod Identity (169.254.170.23), link-local
  if (a === 169 && b === 254) {
    return true;
  }
  // Alibaba Cloud metadata
  if (a === 100 && b === 100 && c === 100 && d === 200) {
    return true;
  }
  // Oracle Cloud metadata
  if (a === 192 && b === 0 && c === 0 && d === 192) {
    return true;
  }
  // Azure WireServer
  if (a === 168 && b === 63 && c === 129 && d === 16) {
    return true;
  }
  return false;
}

function parseIpv6(rawHost: string): readonly number[] | undefined {
  let host = rawHost;
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  if (!host.includes(":")) {
    return undefined;
  }

  let tailGroups: number[] = [];
  const lastColon = host.lastIndexOf(":");
  const lastPart = host.slice(lastColon + 1);
  if (lastPart.includes(".")) {
    const v4 = parseIpv4Loose(lastPart);
    if (!v4) {
      return undefined;
    }
    tailGroups = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    host = host.slice(0, lastColon);
    if (host.endsWith(":")) {
      host += ":";
    }
  }

  const targetTotal = 8 - tailGroups.length;
  const doubleColonParts = host.split("::");
  if (doubleColonParts.length > 2) {
    return undefined;
  }

  const parseSide = (side: string): number[] | undefined => {
    if (!side) return [];
    const segs = side.split(":");
    const out: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) {
        return undefined;
      }
      out.push(Number.parseInt(seg, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSide(doubleColonParts[0]!);
    if (!groups || groups.length !== targetTotal) {
      return undefined;
    }
    return [...groups, ...tailGroups];
  }

  const left = parseSide(doubleColonParts[0]!);
  const right = parseSide(doubleColonParts[1]!);
  if (!left || !right) {
    return undefined;
  }
  const missing = targetTotal - (left.length + right.length);
  if (missing < 1) {
    return undefined;
  }
  return [...left, ...new Array<number>(missing).fill(0), ...right, ...tailGroups];
}

function isBlockedMetadataIpv6(groups: readonly number[]): boolean {
  if (groups.length !== 8) {
    return false;
  }
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const tailIpv4: readonly [number, number, number, number] = [
    (g6 >>> 8) & 0xff,
    g6 & 0xff,
    (g7 >>> 8) & 0xff,
    g7 & 0xff,
  ];

  // IPv4-mapped IPv6 (::ffff:a.b.c.d)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isBlockedMetadataIpv4(tailIpv4);
  }
  // IPv4-translated IPv6 (::ffff:0:a.b.c.d)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return isBlockedMetadataIpv4(tailIpv4);
  }
  // NAT64 well-known prefix (64:ff9b::/96) and local-use NAT64 (64:ff9b:1::/48)
  if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 1)) {
    return true;
  }
  // 6to4 prefix (2002::/16) embedding an IPv4 address in g1..g2
  if (g0 === 0x2002) {
    const embedded6to4: readonly [number, number, number, number] = [
      (g1 >>> 8) & 0xff,
      g1 & 0xff,
      (g2 >>> 8) & 0xff,
      g2 & 0xff,
    ];
    if (isBlockedMetadataIpv4(embedded6to4)) {
      return true;
    }
  }
  // Deprecated IPv4-compatible IPv6 (::a.b.c.d), excluding :: and ::1
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    const isUnspecifiedOrLoopback = g6 === 0 && (g7 === 0 || g7 === 1);
    if (!isUnspecifiedOrLoopback && isBlockedMetadataIpv4(tailIpv4)) {
      return true;
    }
  }
  // Link-local IPv6 (fe80::/10)
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }
  // AWS EC2 IPv6 IMDS (fd00:ec2::254) and EKS Pod Identity (fd00:ec2::23)
  if (
    g0 === 0xfd00 &&
    g1 === 0x0ec2 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0 &&
    g6 === 0 &&
    (g7 === 0x0254 || g7 === 0x0023)
  ) {
    return true;
  }
  // Cloud IPv6 metadata (fd20:ce::254)
  if (
    g0 === 0xfd20 &&
    g1 === 0x00ce &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0 &&
    g6 === 0 &&
    g7 === 0x0254
  ) {
    return true;
  }
  return false;
}

function isBlockedMetadataHost(rawHostname: string): boolean {
  const trimmed = rawHostname.trim();
  if (!trimmed) {
    return false;
  }
  const normalized = trimmed.replace(/\.+$/, "").toLowerCase();
  const ipv6 = parseIpv6(normalized);
  if (ipv6) {
    return isBlockedMetadataIpv6(ipv6);
  }
  const ipv4 = parseIpv4Loose(normalized);
  if (ipv4) {
    return isBlockedMetadataIpv4(ipv4);
  }
  return (
    BLOCKED_METADATA_DOMAINS.has(normalized) ||
    normalized.endsWith(".metadata.google.internal") ||
    normalized.endsWith(".metadata.goog") ||
    normalized.endsWith(".instance-data.ec2.internal")
  );
}

function parseAndValidateBaseUrl(
  rawUrl: string,
  provider: ProviderId,
  model: string,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new GatewayClientError(
      "invalid_request",
      `Invalid HTTP baseUrl for provider "${provider}"`,
      { provider, model },
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new GatewayClientError(
      "invalid_request",
      `Unsupported HTTP baseUrl scheme "${parsed.protocol}" for provider "${provider}"`,
      { provider, model },
    );
  }
  if (parsed.hash.length > 0 || rawUrl.includes("#")) {
    throw new GatewayClientError(
      "invalid_request",
      `HTTP baseUrl for provider "${provider}" must not contain a URL fragment`,
      { provider, model },
    );
  }
  if (!parsed.hostname) {
    throw new GatewayClientError(
      "invalid_request",
      `HTTP baseUrl for provider "${provider}" is missing a host`,
      { provider, model },
    );
  }
  if (isBlockedMetadataHost(parsed.hostname)) {
    throw new GatewayClientError(
      "invalid_request",
      `Blocked metadata host in baseUrl for provider "${provider}"`,
      { provider, model },
    );
  }
  return parsed;
}

function extractOptString(
  record: Readonly<Record<string, unknown>> | undefined,
  key: string,
  provider: ProviderId,
  model: string,
  errorCode: GatewayErrorCode,
): string | undefined {
  if (!record || !(key in record)) {
    return undefined;
  }
  const val = record[key];
  if (val === undefined || val === null) {
    return undefined;
  }
  if (typeof val !== "string") {
    throw new GatewayClientError(
      errorCode,
      `adapterOptions.${key} must be a string`,
      { provider, model },
    );
  }
  return val;
}

function hasHeaderCaseInsensitive(headers: Readonly<Record<string, string>>, target: string): boolean {
  const lowerTarget = target.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      return true;
    }
  }
  return false;
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) {
    try {
      return (await response.text()).slice(0, maxBytes);
    } catch {
      return "";
    }
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let result = "";
  let totalBytes = 0;
  try {
    while (totalBytes < maxBytes) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      const remaining = maxBytes - totalBytes;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      result += decoder.decode(slice, { stream: true });
      totalBytes += slice.byteLength;
      if (value.byteLength > remaining) {
        break;
      }
    }
    result += decoder.decode();
    return result;
  } catch {
    return result;
  } finally {
    try {
      await reader.cancel();
    } catch {
      // Ignore cancel errors.
    }
    reader.releaseLock();
  }
}

const DEFAULT_ENDPOINTS: Partial<
  Record<ProviderId, { readonly baseUrl: string; readonly dialect: HttpProtocolDialect }>
> = {
  openai: { baseUrl: "https://api.openai.com/v1", dialect: "openai" },
  anthropic: { baseUrl: "https://api.anthropic.com", dialect: "anthropic" },
  gemini: {
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    dialect: "gemini",
  },
  xai: { baseUrl: "https://api.x.ai/v1", dialect: "openai" },
  zai: { baseUrl: "https://api.z.ai/api/paas/v4", dialect: "openai" },
  opencode: { baseUrl: "https://opencode.ai/zen/v1", dialect: "openai" },
  subq: { baseUrl: "https://api.subq.ai/v1", dialect: "openai" },
  "bedrock-mantle": {
    baseUrl: "https://bedrock-mantle.us-east-1.amazonaws.com/v1",
    dialect: "openai",
  },
  local: { baseUrl: "http://127.0.0.1:11434/v1", dialect: "openai" },
};

const HTTP_SUPPORTED_PROVIDERS: readonly ProviderId[] = [
  "openai",
  "anthropic",
  "gemini",
  "xai",
  "zai",
  "opencode",
  "subq",
  "bedrock-mantle",
  "local",
];

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

function mapOpenAiFinishReason(reason: unknown): FinishReason {
  switch (reason) {
    case "stop":
      return "stop";
    case "length":
      return "length";
    case "tool_calls":
    case "function_call":
      return "tool_calls";
    case "content_filter":
      return "content_filter";
    default:
      return "unknown";
  }
}

function mapAnthropicStopReason(reason: unknown): FinishReason {
  switch (reason) {
    case "end_turn":
    case "stop_sequence":
      return "stop";
    case "max_tokens":
      return "length";
    case "tool_use":
      return "tool_calls";
    case "refusal":
      return "content_filter";
    default:
      return "unknown";
  }
}

function mapGeminiFinishReason(reason: unknown): FinishReason {
  switch (reason) {
    case "STOP":
      return "stop";
    case "MAX_TOKENS":
      return "length";
    case "SAFETY":
    case "RECITATION":
    case "PROHIBITED_CONTENT":
      return "content_filter";
    default:
      return "unknown";
  }
}

/**
 * Direct HTTP adapter for paid API keys and local/self-hosted endpoints ONLY.
 * Enforces the hard P0 OAuth guard rejecting OAuth credentials or authMode: "oauth".
 */
export class HttpApiAdapter implements GatewayAdapter {
  readonly name = "http-api";
  readonly supportedProviders: readonly ProviderId[] = HTTP_SUPPORTED_PROVIDERS;
  readonly supportedAuthModes: readonly AuthMode[] = ["api_key", "local"];

  private readonly options: HttpApiAdapterOptions;

  constructor(options: HttpApiAdapterOptions = {}) {
    this.options = options;
  }

  private resolveEndpoint(request: InferenceRequest): ResolvedEndpoint {
    if (!HTTP_SUPPORTED_PROVIDERS.includes(request.provider)) {
      throw new GatewayClientError(
        "provider_unavailable",
        `HttpApiAdapter does not support provider "${request.provider}"`,
        { provider: request.provider, model: request.model },
      );
    }

    const providerCfg = this.options.providers?.[request.provider];
    const defaults = DEFAULT_ENDPOINTS[request.provider];
    const adapterOpts = request.adapterOptions ?? {};

    const configuredBaseUrl =
      providerCfg?.baseUrl ?? this.options.defaultBaseUrl ?? defaults?.baseUrl;

    const reqBaseUrlCamel = extractOptString(
      adapterOpts,
      "baseUrl",
      request.provider,
      request.model,
      "invalid_request",
    );
    const reqBaseUrlSnake = extractOptString(
      adapterOpts,
      "base_url",
      request.provider,
      request.model,
      "invalid_request",
    );
    if (
      reqBaseUrlCamel !== undefined &&
      reqBaseUrlSnake !== undefined &&
      reqBaseUrlCamel !== reqBaseUrlSnake
    ) {
      throw new GatewayClientError(
        "invalid_request",
        "Conflicting adapterOptions.baseUrl and adapterOptions.base_url values",
        { provider: request.provider, model: request.model },
      );
    }
    const requestedBaseUrl = reqBaseUrlCamel ?? reqBaseUrlSnake;

    if (requestedBaseUrl !== undefined && !this.options.allowPerRequestBaseUrl) {
      throw new GatewayClientError(
        "invalid_request",
        "Per-request adapterOptions.baseUrl overrides are disabled. Configure providers.<id>.baseUrl or set allowPerRequestBaseUrl: true.",
        { provider: request.provider, model: request.model },
      );
    }

    const baseUrl = requestedBaseUrl ?? configuredBaseUrl;
    if (!baseUrl) {
      throw new GatewayClientError(
        "invalid_request",
        `No HTTP baseUrl configured for provider "${request.provider}"`,
        { provider: request.provider, model: request.model },
      );
    }

    const parsedTarget = parseAndValidateBaseUrl(baseUrl, request.provider, request.model);

    const dialect: HttpProtocolDialect =
      providerCfg?.dialect ?? this.options.defaultDialect ?? defaults?.dialect ?? "openai";

    const reqApiKeyCamel = extractOptString(
      adapterOpts,
      "apiKey",
      request.provider,
      request.model,
      "invalid_request",
    );
    const reqApiKeySnake = extractOptString(
      adapterOpts,
      "api_key",
      request.provider,
      request.model,
      "invalid_request",
    );
    if (
      reqApiKeyCamel !== undefined &&
      reqApiKeySnake !== undefined &&
      reqApiKeyCamel !== reqApiKeySnake
    ) {
      throw new GatewayClientError(
        "invalid_request",
        "Conflicting adapterOptions.apiKey and adapterOptions.api_key values",
        { provider: request.provider, model: request.model },
      );
    }
    const requestedApiKey = reqApiKeyCamel ?? reqApiKeySnake;

    // When a per-request baseUrl override targets a different origin (or no configured baseUrl
    // exists), drop ALL configured headers and configured/default API keys even if the request
    // supplies its own apiKey.
    const originAnchorBaseUrl =
      providerCfg?.baseUrl ??
      this.options.defaultBaseUrl ??
      (providerCfg !== undefined ? defaults?.baseUrl : undefined);
    let isCrossOriginOverride = false;
    if (requestedBaseUrl !== undefined) {
      if (!originAnchorBaseUrl) {
        isCrossOriginOverride = true;
      } else {
        try {
          const parsedConfigured = new URL(originAnchorBaseUrl);
          if (parsedConfigured.origin !== parsedTarget.origin) {
            isCrossOriginOverride = true;
          }
        } catch {
          isCrossOriginOverride = true;
        }
      }
    }

    // Never send defaultApiKey, defaultHeaders, or defaultIsGateway to an arbitrary unconfigured
    // vendor or to a provider whose origin differs from defaultBaseUrl.
    let defaultBaseUrlOriginMatchesTarget = false;
    if (!isCrossOriginOverride && this.options.defaultBaseUrl !== undefined) {
      try {
        const parsedDefault = new URL(this.options.defaultBaseUrl);
        if (parsedDefault.origin === parsedTarget.origin) {
          defaultBaseUrlOriginMatchesTarget = true;
        }
      } catch {
        defaultBaseUrlOriginMatchesTarget = false;
      }
    }
    const defaultOriginMatchesTarget =
      !isCrossOriginOverride &&
      (defaultBaseUrlOriginMatchesTarget ||
        (this.options.defaultBaseUrl === undefined && providerCfg !== undefined));

    let configuredApiKey: string | undefined;
    if (!isCrossOriginOverride) {
      if (providerCfg?.apiKey !== undefined) {
        configuredApiKey = providerCfg.apiKey;
      } else if (this.options.defaultApiKey !== undefined && defaultOriginMatchesTarget) {
        configuredApiKey = this.options.defaultApiKey;
      }
    }

    const apiKey = requestedApiKey ?? configuredApiKey;

    const perRequestHeaders: Record<string, string> = {};
    if (typeof adapterOpts["headers"] === "object" && adapterOpts["headers"] !== null) {
      for (const [k, v] of Object.entries(adapterOpts["headers"] as Record<string, unknown>)) {
        if (typeof v === "string") {
          perRequestHeaders[k] = v;
        }
      }
    }

    const headers: Record<string, string> = isCrossOriginOverride
      ? { ...perRequestHeaders }
      : {
          ...(defaultOriginMatchesTarget ? this.options.defaultHeaders : undefined),
          ...providerCfg?.headers,
          ...perRequestHeaders,
        };

    const reqCredentialTypeCamel = extractOptString(
      adapterOpts,
      "credentialType",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const reqCredentialTypeSnake = extractOptString(
      adapterOpts,
      "credential_type",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const topCredentialTypeCamel = extractOptString(
      request as unknown as Readonly<Record<string, unknown>>,
      "credentialType",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const topCredentialTypeSnake = extractOptString(
      request as unknown as Readonly<Record<string, unknown>>,
      "credential_type",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const providerCredentialTypeSnake = extractOptString(
      providerCfg as unknown as Readonly<Record<string, unknown>> | undefined,
      "credential_type",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const providerAuthModeCamel = extractOptString(
      providerCfg as unknown as Readonly<Record<string, unknown>> | undefined,
      "authMode",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const providerAuthModeSnake = extractOptString(
      providerCfg as unknown as Readonly<Record<string, unknown>> | undefined,
      "auth_mode",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );

    const reqAuthModeCamel = extractOptString(
      adapterOpts,
      "authMode",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const reqAuthModeSnake = extractOptString(
      adapterOpts,
      "auth_mode",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );
    const requestAuthModeSnake = extractOptString(
      request as unknown as Readonly<Record<string, unknown>>,
      "auth_mode",
      request.provider,
      request.model,
      "oauth_direct_http_forbidden",
    );

    return {
      baseUrl: trimTrailingSlash(baseUrl),
      dialect,
      apiKey,
      headers,
      credentialTypes: [
        providerCfg?.credentialType,
        providerCredentialTypeSnake,
        topCredentialTypeCamel,
        topCredentialTypeSnake,
        reqCredentialTypeCamel,
        reqCredentialTypeSnake,
      ],
      overrideAuthModes: [
        providerAuthModeCamel,
        providerAuthModeSnake,
        requestAuthModeSnake,
        reqAuthModeCamel,
        reqAuthModeSnake,
      ],
      anthropicVersion: providerCfg?.anthropicVersion ?? "2023-06-01",
      isGateway:
        !isCrossOriginOverride &&
        (providerCfg?.isGateway ??
          (defaultBaseUrlOriginMatchesTarget ? (this.options.defaultIsGateway ?? false) : false)),
    };
  }

  private buildRequest(
    request: InferenceRequest,
    endpoint: ResolvedEndpoint,
  ): { readonly url: string; readonly headers: Record<string, string>; readonly body: string } {
    const { system, messages } = normalizeMessages(request);
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "text/event-stream",
      ...endpoint.headers,
    };

    if (endpoint.isGateway) {
      const attributionEntries: readonly (readonly [string, string | undefined])[] = [
        ["x-gateway-project", request.metadata?.project],
        ["x-gateway-issue", request.metadata?.issue],
        ["x-gateway-agent", request.metadata?.agent],
        ["x-gateway-session", request.metadata?.sessionId],
      ];
      for (const [headerName, rawValue] of attributionEntries) {
        if (rawValue === undefined) continue;
        const validated = validateAttributionHeaderValue(
          headerName,
          rawValue,
          request.provider,
          request.model,
        );
        if (validated !== undefined && !hasHeaderCaseInsensitive(headers, headerName)) {
          headers[headerName] = validated;
        }
      }
    }

    if (endpoint.dialect === "anthropic") {
      if (endpoint.apiKey && !hasHeaderCaseInsensitive(headers, "x-api-key")) {
        headers["x-api-key"] = endpoint.apiKey;
      }
      if (!hasHeaderCaseInsensitive(headers, "anthropic-version")) {
        headers["anthropic-version"] = endpoint.anthropicVersion;
      }
      const payload: Record<string, unknown> = {
        model: request.model,
        stream: true,
        max_tokens: request.maxTokens ?? 4096,
        messages: messages.map((m) => ({
          role: m.role === "assistant" ? "assistant" : "user",
          content: contentToPlainText(m.content),
        })),
      };
      if (system) {
        payload["system"] = system;
      }
      if (request.temperature !== undefined) {
        payload["temperature"] = request.temperature;
      }
      if (request.tools && request.tools.length > 0) {
        payload["tools"] = request.tools.map((t) => ({
          name: t.name,
          description: t.description,
          input_schema: t.inputSchema,
        }));
      }
      if (request.reasoningEffort && request.reasoningEffort !== "none") {
        payload["thinking"] = { type: "enabled", budget_tokens: 2048 };
      }
      const url = endpoint.baseUrl.endsWith("/v1/messages")
        ? endpoint.baseUrl
        : `${endpoint.baseUrl}/v1/messages`;
      return { url, headers, body: JSON.stringify(payload) };
    }

    if (endpoint.dialect === "gemini") {
      if (endpoint.apiKey && !hasHeaderCaseInsensitive(headers, "x-goog-api-key")) {
        headers["x-goog-api-key"] = endpoint.apiKey;
      }
      const payload: Record<string, unknown> = {
        contents: messages.map((m) => ({
          role: m.role === "assistant" ? "model" : "user",
          parts: [{ text: contentToPlainText(m.content) }],
        })),
      };
      if (system) {
        payload["systemInstruction"] = { parts: [{ text: system }] };
      }
      const generationConfig: Record<string, unknown> = {};
      if (request.temperature !== undefined) {
        generationConfig["temperature"] = request.temperature;
      }
      if (request.maxTokens !== undefined) {
        generationConfig["maxOutputTokens"] = request.maxTokens;
      }
      if (request.responseFormat?.type === "json_object") {
        generationConfig["responseMimeType"] = "application/json";
      } else if (request.responseFormat?.type === "json_schema") {
        generationConfig["responseMimeType"] = "application/json";
        generationConfig["responseSchema"] = request.responseFormat.jsonSchema.schema;
      }
      if (Object.keys(generationConfig).length > 0) {
        payload["generationConfig"] = generationConfig;
      }
      if (request.tools && request.tools.length > 0) {
        payload["tools"] = [
          {
            functionDeclarations: request.tools.map((t) => ({
              name: t.name,
              description: t.description,
              parameters: t.inputSchema,
            })),
          },
        ];
      }
      const encodedModel = encodeURIComponent(request.model);
      const url = `${endpoint.baseUrl}/models/${encodedModel}:streamGenerateContent?alt=sse`;
      return { url, headers, body: JSON.stringify(payload) };
    }

    // OpenAI-compatible dialect
    if (endpoint.apiKey && !hasHeaderCaseInsensitive(headers, "authorization")) {
      headers["authorization"] = `Bearer ${endpoint.apiKey}`;
    }

    const openAiMessages: Array<Record<string, unknown>> = [];
    if (system) {
      openAiMessages.push({ role: "system", content: system });
    }
    for (const m of messages) {
      const msg: Record<string, unknown> = {
        role: m.role,
        content: contentToPlainText(m.content),
      };
      if (m.name) msg["name"] = m.name;
      if (m.toolCallId) msg["tool_call_id"] = m.toolCallId;
      openAiMessages.push(msg);
    }

    const payload: Record<string, unknown> = {
      model: request.model,
      stream: true,
      stream_options: { include_usage: true },
      messages: openAiMessages,
    };
    if (request.temperature !== undefined) {
      payload["temperature"] = request.temperature;
    }
    if (request.maxTokens !== undefined) {
      payload["max_tokens"] = request.maxTokens;
    }
    if (request.reasoningEffort && request.reasoningEffort !== "none") {
      payload["reasoning_effort"] = request.reasoningEffort;
    }
    if (request.tools && request.tools.length > 0) {
      payload["tools"] = request.tools.map((t) => ({
        type: "function",
        function: {
          name: t.name,
          description: t.description,
          parameters: t.inputSchema,
          ...(t.strict !== undefined ? { strict: t.strict } : {}),
        },
      }));
    }
    if (request.responseFormat?.type === "json_object") {
      payload["response_format"] = { type: "json_object" };
    } else if (request.responseFormat?.type === "json_schema") {
      payload["response_format"] = {
        type: "json_schema",
        json_schema: {
          name: request.responseFormat.jsonSchema.name,
          description: request.responseFormat.jsonSchema.description,
          schema: request.responseFormat.jsonSchema.schema,
          strict: request.responseFormat.jsonSchema.strict ?? true,
        },
      };
    }

    const url = endpoint.baseUrl.endsWith("/chat/completions")
      ? endpoint.baseUrl
      : `${endpoint.baseUrl}/chat/completions`;
    return { url, headers, body: JSON.stringify(payload) };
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

    let secretsToRedact: (string | undefined)[] = [];

    try {
      const endpoint = this.resolveEndpoint(request);
      const urlQuerySecrets: string[] = [];
      try {
        const parsedEndpointUrl = new URL(endpoint.baseUrl);
        for (const [, val] of parsedEndpointUrl.searchParams.entries()) {
          if (val.length >= 6) {
            urlQuerySecrets.push(val);
          }
        }
      } catch {
        // Ignored; assertDirectHttpAllowed handles malformed URLs.
      }
      secretsToRedact = collectSecretsWithBareTokens([
        endpoint.apiKey,
        ...Object.values(endpoint.headers),
        ...urlQuerySecrets,
      ]);

      // Hard P0 OAuth guard: runs BEFORE any network I/O.
      assertDirectHttpAllowed({
        provider: request.provider,
        model: request.model,
        authMode: request.authMode as string | undefined,
        authModes: endpoint.overrideAuthModes,
        credentialTypes: endpoint.credentialTypes,
        apiKey: endpoint.apiKey,
        baseUrl: endpoint.baseUrl,
        headers: endpoint.headers,
        unsafeAllowOAuthDirectHttp: this.options.unsafeAllowOAuthDirectHttp,
      });

      if (endpoint.apiKey !== undefined && /[\r\n]/.test(endpoint.apiKey)) {
        throw new GatewayClientError(
          "invalid_request",
          `Invalid API key for provider "${request.provider}": header values must not contain CR or LF characters`,
          { provider: request.provider, model: request.model },
        );
      }
      for (const [headerName, headerValue] of Object.entries(endpoint.headers)) {
        if (/[\r\n]/.test(headerName) || /[\r\n]/.test(headerValue)) {
          throw new GatewayClientError(
            "invalid_request",
            `Invalid HTTP header "${headerName.replace(/[\r\n]/g, "")}": must not contain CR or LF characters`,
            { provider: request.provider, model: request.model },
          );
        }
      }

      if (managedAbort.signal.aborted) {
        yield events.error(managedAbort.toError(request.provider, request.model));
        return;
      }

      const fetchImpl = this.options.fetch ?? globalThis.fetch;
      if (typeof fetchImpl !== "function") {
        throw new GatewayClientError(
          "provider_unavailable",
          "Global fetch is unavailable and no custom fetch was provided",
          { provider: request.provider, model: request.model },
        );
      }

      const built = this.buildRequest(request, endpoint);
      const effectiveAuthMode: AuthMode =
        request.authMode ?? (request.provider === "local" ? "local" : "api_key");

      yield events.start({
        authMode: effectiveAuthMode,
        requestId: request.metadata?.requestId,
      });

      const response = await fetchImpl(built.url, {
        method: "POST",
        headers: built.headers,
        body: built.body,
        redirect: "manual",
        signal: managedAbort.signal,
      });

      if (response.status >= 300 && response.status < 400) {
        yield events.error(
          new GatewayClientError(
            "upstream_error",
            `HTTP ${response.status} redirect from ${request.provider} rejected to prevent credential forwarding`,
            {
              provider: request.provider,
              model: request.model,
              statusCode: response.status,
              retryable: false,
            },
          ),
        );
        return;
      }

      if (!response.ok) {
        const maxErrorBytes = this.options.maxErrorBodyBytes ?? DEFAULT_MAX_ERROR_BODY_BYTES;
        const rawBody = await readBoundedText(response, maxErrorBytes);
        const errorBody = redactSecrets(rawBody, secretsToRedact).slice(0, 500);
        const safeStatusText = redactSecrets(response.statusText, secretsToRedact).slice(0, 200);
        const code = classifyHttpStatus(response.status);
        yield events.error(
          new GatewayClientError(
            code,
            `HTTP ${response.status} from ${request.provider}: ${errorBody || safeStatusText}`,
            {
              provider: request.provider,
              model: request.model,
              statusCode: response.status,
            },
          ),
        );
        return;
      }

      if (!response.body) {
        yield events.error(
          new GatewayClientError("upstream_error", "HTTP response contained no body stream", {
            provider: request.provider,
            model: request.model,
            statusCode: response.status,
          }),
        );
        return;
      }

      let usage: UsageMetrics = emptyUsage();
      let finishReason: FinishReason = "stop";
      const pendingTools = new Map<number, { id: string; name: string; argumentsJson: string }>();

      for await (const sse of parseSseStream(response.body, managedAbort.signal, {
        maxLineBytes: this.options.maxLineBytes,
        maxEventBytes: this.options.maxEventBytes,
      })) {
        if (managedAbort.signal.aborted) {
          yield events.error(managedAbort.toError(request.provider, request.model));
          return;
        }

        const data = sse.data.trim();
        if (!data || data === "[DONE]") {
          continue;
        }

        let parsed: Record<string, unknown>;
        try {
          const val: unknown = JSON.parse(data);
          if (!val || typeof val !== "object" || Array.isArray(val)) {
            continue;
          }
          parsed = val as Record<string, unknown>;
        } catch {
          continue;
        }

        if (endpoint.dialect === "anthropic") {
          const eventType = sse.event ?? (typeof parsed["type"] === "string" ? parsed["type"] : "");
          const index = typeof parsed["index"] === "number" ? parsed["index"] : 0;

          if (eventType === "message_start") {
            const msg = parsed["message"] as Record<string, unknown> | undefined;
            const u = msg?.["usage"] as Record<string, unknown> | undefined;
            if (u) {
              const patch: Partial<UsageMetrics> = {
                ...(typeof u["input_tokens"] === "number" ? { inputTokens: u["input_tokens"] } : {}),
                ...(typeof u["cache_read_input_tokens"] === "number"
                  ? { cacheReadTokens: u["cache_read_input_tokens"] }
                  : {}),
                ...(typeof u["cache_creation_input_tokens"] === "number"
                  ? { cacheWriteTokens: u["cache_creation_input_tokens"] }
                  : {}),
              };
              usage = mergeUsage(usage, patch);
              yield events.usage(patch);
            }
          } else if (eventType === "content_block_start") {
            const block = parsed["content_block"] as Record<string, unknown> | undefined;
            if (block?.["type"] === "tool_use") {
              pendingTools.set(index, {
                id: typeof block["id"] === "string" ? block["id"] : `tool_${index}`,
                name: typeof block["name"] === "string" ? block["name"] : "unknown",
                argumentsJson: "",
              });
            }
          } else if (eventType === "content_block_delta") {
            const delta = parsed["delta"] as Record<string, unknown> | undefined;
            const deltaType = delta?.["type"];
            if (deltaType === "thinking_delta" && typeof delta?.["thinking"] === "string") {
              recordFirstToken();
              yield events.thinkingDelta(delta["thinking"], index);
            } else if (deltaType === "text_delta" && typeof delta?.["text"] === "string") {
              recordFirstToken();
              yield events.textDelta(delta["text"], index);
            } else if (
              deltaType === "input_json_delta" &&
              typeof delta?.["partial_json"] === "string"
            ) {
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
          } else if (eventType === "content_block_stop") {
            const pending = pendingTools.get(index);
            if (pending) {
              pendingTools.delete(index);
              yield events.toolCall(
                {
                  id: pending.id,
                  name: pending.name,
                  argumentsJson: pending.argumentsJson || "{}",
                  arguments: safeParseJson(pending.argumentsJson || "{}"),
                },
                index,
              );
            }
          } else if (eventType === "message_delta") {
            const delta = parsed["delta"] as Record<string, unknown> | undefined;
            if (delta?.["stop_reason"] !== undefined) {
              finishReason = mapAnthropicStopReason(delta["stop_reason"]);
            }
            const u = parsed["usage"] as Record<string, unknown> | undefined;
            if (u && typeof u["output_tokens"] === "number") {
              const patch: Partial<UsageMetrics> = { outputTokens: u["output_tokens"] };
              usage = mergeUsage(usage, patch);
              yield events.usage(patch);
            }
          } else if (eventType === "error") {
            const errObj = parsed["error"] as Record<string, unknown> | undefined;
            const msg =
              typeof errObj?.["message"] === "string"
                ? errObj["message"]
                : "Anthropic streaming error";
            yield events.error(
              normalizeError(new Error(msg), {
                provider: request.provider,
                model: request.model,
                secrets: secretsToRedact,
              }),
            );
            return;
          }
        } else if (endpoint.dialect === "gemini") {
          const candidates = parsed["candidates"];
          if (Array.isArray(candidates) && candidates.length > 0) {
            const candidate = candidates[0] as Record<string, unknown>;
            const content = candidate["content"] as Record<string, unknown> | undefined;
            const parts = content?.["parts"];
            if (Array.isArray(parts)) {
              for (let i = 0; i < parts.length; i++) {
                const part = parts[i] as Record<string, unknown> | undefined;
                if (!part) continue;
                if (part["thought"] === true && typeof part["text"] === "string") {
                  recordFirstToken();
                  yield events.thinkingDelta(part["text"], i);
                } else if (typeof part["text"] === "string") {
                  recordFirstToken();
                  yield events.textDelta(part["text"], i);
                } else if (part["functionCall"] && typeof part["functionCall"] === "object") {
                  recordFirstToken();
                  const fc = part["functionCall"] as Record<string, unknown>;
                  const args = fc["args"] ?? {};
                  const argumentsJson =
                    typeof args === "string" ? args : JSON.stringify(args);
                  yield events.toolCall(
                    {
                      id: typeof fc["id"] === "string" ? fc["id"] : `gemini_tool_${i}`,
                      name: typeof fc["name"] === "string" ? fc["name"] : "unknown",
                      argumentsJson,
                      arguments: typeof args === "string" ? safeParseJson(args) : args,
                    },
                    i,
                  );
                }
              }
            }
            if (typeof candidate["finishReason"] === "string") {
              finishReason = mapGeminiFinishReason(candidate["finishReason"]);
            }
          }
          const usageMeta = parsed["usageMetadata"] as Record<string, unknown> | undefined;
          if (usageMeta) {
            const patch: Partial<UsageMetrics> = {
              ...(typeof usageMeta["promptTokenCount"] === "number"
                ? { inputTokens: usageMeta["promptTokenCount"] }
                : {}),
              ...(typeof usageMeta["candidatesTokenCount"] === "number"
                ? { outputTokens: usageMeta["candidatesTokenCount"] }
                : {}),
              ...(typeof usageMeta["thoughtsTokenCount"] === "number"
                ? { reasoningTokens: usageMeta["thoughtsTokenCount"] }
                : {}),
              ...(typeof usageMeta["cachedContentTokenCount"] === "number"
                ? { cacheReadTokens: usageMeta["cachedContentTokenCount"] }
                : {}),
            };
            usage = mergeUsage(usage, patch);
            yield events.usage(patch);
          }
        } else {
          // OpenAI-compatible SSE chunk
          const choices = parsed["choices"];
          if (Array.isArray(choices) && choices.length > 0) {
            const choice = choices[0] as Record<string, unknown>;
            const delta = choice["delta"] as Record<string, unknown> | undefined;
            if (delta) {
              const reasoning =
                typeof delta["reasoning_content"] === "string"
                  ? delta["reasoning_content"]
                  : typeof delta["reasoning"] === "string"
                    ? delta["reasoning"]
                    : undefined;
              if (reasoning && reasoning.length > 0) {
                recordFirstToken();
                yield events.thinkingDelta(reasoning);
              }
              if (typeof delta["content"] === "string" && delta["content"].length > 0) {
                recordFirstToken();
                yield events.textDelta(delta["content"]);
              }
              const toolCalls = delta["tool_calls"];
              if (Array.isArray(toolCalls)) {
                for (const rawTc of toolCalls) {
                  const tc = rawTc as Record<string, unknown>;
                  const idx = typeof tc["index"] === "number" ? tc["index"] : 0;
                  const existing = pendingTools.get(idx) ?? {
                    id: typeof tc["id"] === "string" ? tc["id"] : `call_${idx}`,
                    name: "",
                    argumentsJson: "",
                  };
                  if (typeof tc["id"] === "string") {
                    existing.id = tc["id"];
                  }
                  const fn = tc["function"] as Record<string, unknown> | undefined;
                  if (typeof fn?.["name"] === "string") {
                    existing.name = fn["name"];
                  }
                  const argDelta = typeof fn?.["arguments"] === "string" ? fn["arguments"] : "";
                  existing.argumentsJson += argDelta;
                  pendingTools.set(idx, existing);
                  recordFirstToken();
                  yield events.toolCallDelta({
                    index: idx,
                    id: existing.id,
                    name: existing.name || undefined,
                    argumentsDelta: argDelta,
                  });
                }
              }
            }
            if (choice["finish_reason"] !== undefined && choice["finish_reason"] !== null) {
              finishReason = mapOpenAiFinishReason(choice["finish_reason"]);
            }
          }

          const rawUsage = parsed["usage"] as Record<string, unknown> | undefined;
          if (rawUsage) {
            const promptDetails = rawUsage["prompt_tokens_details"] as
              | Record<string, unknown>
              | undefined;
            const completionDetails = rawUsage["completion_tokens_details"] as
              | Record<string, unknown>
              | undefined;
            const patch: Partial<UsageMetrics> = {
              ...(typeof rawUsage["prompt_tokens"] === "number"
                ? { inputTokens: rawUsage["prompt_tokens"] }
                : {}),
              ...(typeof rawUsage["completion_tokens"] === "number"
                ? { outputTokens: rawUsage["completion_tokens"] }
                : {}),
              ...(typeof completionDetails?.["reasoning_tokens"] === "number"
                ? { reasoningTokens: completionDetails["reasoning_tokens"] }
                : {}),
              ...(typeof promptDetails?.["cached_tokens"] === "number"
                ? { cacheReadTokens: promptDetails["cached_tokens"] }
                : {}),
            };
            usage = mergeUsage(usage, patch);
            yield events.usage(patch);
          }
        }
      }

      if (managedAbort.signal.aborted) {
        yield events.error(managedAbort.toError(request.provider, request.model));
        return;
      }

      // Emit any completed OpenAI-style streamed tool calls.
      for (const [idx, pending] of pendingTools.entries()) {
        const toolCall: ToolCall = {
          id: pending.id,
          name: pending.name || "unknown",
          argumentsJson: pending.argumentsJson || "{}",
          arguments: safeParseJson(pending.argumentsJson || "{}"),
        };
        yield events.toolCall(toolCall, idx);
      }

      const pricing = this.options.pricing?.[request.model];
      const computedCost = computeCostUsdMicros(usage, pricing);
      if (computedCost !== usage.costUsdMicros) {
        usage = mergeUsage(usage, { costUsdMicros: computedCost });
        yield events.usage({ costUsdMicros: computedCost });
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
        normalizeError(error, {
          provider: request.provider,
          model: request.model,
          secrets: secretsToRedact,
        }),
      );
    } finally {
      managedAbort.cleanup();
    }
  }
}
