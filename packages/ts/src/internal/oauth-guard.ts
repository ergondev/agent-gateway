import type { ProviderId } from "../contract.js";
import { GatewayClientError } from "../errors.js";

export interface OAuthGuardInput {
  readonly provider: ProviderId | string;
  readonly model?: string;
  readonly authMode?: string;
  readonly credentialType?: string;
  /** Additional credentialType sources (e.g. both provider config and per-request). Rejects if ANY is OAuth. */
  readonly credentialTypes?: readonly (string | undefined)[];
  readonly apiKey?: string;
  readonly baseUrl?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly unsafeAllowOAuthDirectHttp?: boolean;
}

const OAUTH_TOKEN_PREFIXES = [
  "sk-ant-oat",
  "sk-ant-ort",
  "ya29.",
  "aisg_",
  "oauth_",
  "oauth2_",
  "gho_",
  "ghu_",
];

function stripBearerPrefix(value: string): string {
  const trimmed = value.trim();
  if (/^bearer\s+/i.test(trimmed)) {
    return trimmed.replace(/^bearer\s+/i, "").trim();
  }
  return trimmed;
}

function decodeJwtPayload(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return undefined;
  }
  const payloadSegment = parts[1];
  if (!payloadSegment || payloadSegment.length < 4) {
    return undefined;
  }
  try {
    const normalized = payloadSegment.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    const json = Buffer.from(padded, "base64").toString("utf8");
    const parsed: unknown = JSON.parse(json);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function looksLikeOAuthCredential(rawValue: string | undefined): boolean {
  if (!rawValue) {
    return false;
  }
  const token = stripBearerPrefix(rawValue);
  if (!token) {
    return false;
  }
  const lower = token.toLowerCase();
  for (const prefix of OAUTH_TOKEN_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return true;
    }
  }

  const jwtPayload = decodeJwtPayload(token);
  if (jwtPayload) {
    const hasOAuthClaim =
      "scope" in jwtPayload ||
      "scp" in jwtPayload ||
      "azp" in jwtPayload ||
      "client_id" in jwtPayload ||
      "https://api.openai.com/auth" in jwtPayload;
    const iss = typeof jwtPayload["iss"] === "string" ? jwtPayload["iss"].toLowerCase() : "";
    const isProviderOAuthIssuer =
      iss.includes("accounts.google.com") ||
      iss.includes("auth.openai.com") ||
      iss.includes("anthropic.com") ||
      iss.includes("oauth");
    if (hasOAuthClaim || isProviderOAuthIssuer) {
      return true;
    }
  }

  return false;
}

function containsEmbeddedOAuthToken(rawValue: string | undefined): boolean {
  if (!rawValue) {
    return false;
  }
  if (looksLikeOAuthCredential(rawValue)) {
    return true;
  }
  // Split compound header/query values (e.g. cookies `t=ya29.xxx; ...`, query params, proxy headers)
  const segments = rawValue.split(/[;\s,&=#?]+/);
  for (const segment of segments) {
    if (segment.length >= 6 && looksLikeOAuthCredential(segment)) {
      return true;
    }
  }
  return false;
}

function inspectUrlForOAuth(rawUrl: string | undefined): string | undefined {
  if (!rawUrl) {
    return undefined;
  }
  try {
    const parsed = new URL(rawUrl);
    if (containsEmbeddedOAuthToken(parsed.username) || containsEmbeddedOAuthToken(parsed.password)) {
      return "URL credentials";
    }
    for (const [key, value] of parsed.searchParams.entries()) {
      const lowerKey = key.toLowerCase();
      if (
        lowerKey === "access_token" ||
        lowerKey === "oauth_token" ||
        lowerKey === "id_token" ||
        containsEmbeddedOAuthToken(value)
      ) {
        return `URL query parameter "${key}"`;
      }
    }
    if (parsed.hash && containsEmbeddedOAuthToken(parsed.hash.slice(1))) {
      return "URL fragment";
    }
  } catch {
    // Fallback raw scan if URL fails to parse.
    if (containsEmbeddedOAuthToken(rawUrl)) {
      return "URL";
    }
  }
  return undefined;
}

/**
 * Hard P0 OAuth guard for direct HTTP adapters.
 * Rejects OAuth authMode or OAuth credentials unless unsafeAllowOAuthDirectHttp === true.
 */
export function assertDirectHttpAllowed(input: OAuthGuardInput): void {
  if (input.unsafeAllowOAuthDirectHttp === true) {
    return;
  }

  const normalizedAuthMode = input.authMode?.trim().toLowerCase();
  if (normalizedAuthMode === "oauth") {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      "Direct HTTP inference is forbidden for authMode \"oauth\". Use the official provider SDK or unmodified CLI adapter instead.",
      { provider: input.provider, model: input.model },
    );
  }

  const allCredentialTypes = [
    input.credentialType,
    ...(input.credentialTypes ?? []),
  ];
  for (const rawType of allCredentialTypes) {
    const normalizedCredentialType = rawType?.trim().toLowerCase();
    if (normalizedCredentialType === "oauth" || normalizedCredentialType === "oauth2") {
      throw new GatewayClientError(
        "oauth_direct_http_forbidden",
        "Direct HTTP inference is forbidden for OAuth credentials. Use the official provider SDK or unmodified CLI adapter instead.",
        { provider: input.provider, model: input.model },
      );
    }
  }

  if (containsEmbeddedOAuthToken(input.apiKey)) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      "Detected an OAuth token in direct HTTP configuration. Direct HTTP calls with OAuth credentials are forbidden.",
      { provider: input.provider, model: input.model },
    );
  }

  const urlHit = inspectUrlForOAuth(input.baseUrl);
  if (urlHit) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      `Detected an OAuth token in ${urlHit}. Direct HTTP calls with OAuth credentials are forbidden.`,
      { provider: input.provider, model: input.model },
    );
  }

  if (input.headers) {
    for (const [headerName, headerValue] of Object.entries(input.headers)) {
      if (containsEmbeddedOAuthToken(headerValue)) {
        throw new GatewayClientError(
          "oauth_direct_http_forbidden",
          `Detected an OAuth token in HTTP header "${headerName}". Direct HTTP calls with OAuth credentials are forbidden.`,
          { provider: input.provider, model: input.model },
        );
      }
    }
  }
}
