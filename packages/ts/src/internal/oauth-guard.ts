import type { ProviderId } from "../contract.js";
import { GatewayClientError } from "../errors.js";

export interface OAuthGuardInput {
  readonly provider: ProviderId | string;
  readonly model?: string;
  readonly authMode?: string;
  /** Additional authMode sources (e.g. camelCase/snake_case aliases or request + override). */
  readonly authModes?: readonly (string | undefined)[];
  /** Snake-case alias for authMode; checked alongside authMode and rejected on conflict. */
  readonly auth_mode?: string;
  readonly credentialType?: string;
  /** Snake-case alias for credentialType; checked alongside credentialType and rejected on conflict. */
  readonly credential_type?: string;
  /** Additional credentialType sources (e.g. both provider config and per-request). Rejects if ANY is disallowed or conflicts. */
  readonly credentialTypes?: readonly (string | undefined)[];
  readonly apiKey?: string;
  readonly baseUrl?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly unsafeAllowOAuthDirectHttp?: boolean;
}

export const OAUTH_TOKEN_PREFIXES = [
  "sk-ant-oat",
  "sk-ant-ort",
  "ya29.",
  "aisg_",
  "oauth_",
  "oauth2_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "1//",
] as const;

const ALLOWED_DIRECT_HTTP_AUTH_MODES = new Set(["api_key", "local"]);
const ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES = new Set(["api_key", "local", "none"]);

function hexVal(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  if (code >= 0x61 && code <= 0x66) {
    return code - 0x61 + 10;
  }
  if (code >= 0x41 && code <= 0x46) {
    return code - 0x41 + 10;
  }
  return -1;
}

function percentDecodeOnce(input: string): string {
  if (!input.includes("%")) {
    return input;
  }
  const src = Buffer.from(input, "utf8");
  const out: number[] = [];
  let i = 0;
  while (i < src.length) {
    if (src[i] === 0x25 && i + 2 < src.length) {
      const hi = hexVal(src[i + 1]!);
      const lo = hexVal(src[i + 2]!);
      if (hi >= 0 && lo >= 0) {
        out.push((hi << 4) | lo);
        i += 3;
        continue;
      }
    }
    out.push(src[i]!);
    i += 1;
  }
  return Buffer.from(out).toString("utf8");
}

function percentDecodeStr(input: string): string {
  let current = percentDecodeOnce(input);
  if (current !== input && current.includes("%")) {
    current = percentDecodeOnce(current);
  }
  return current;
}

function stripBearerPrefix(value: string): string {
  const trimmed = value.trim();
  const match = /^bearer[\s:]+(.+)$/i.exec(trimmed);
  if (match && match[1]) {
    return match[1].trim();
  }
  return trimmed;
}

function decodeBase64Payload(encoded: string): string | undefined {
  const cleaned = encoded.trim().replace(/^["']+|["']+$/g, "");
  if (!cleaned || cleaned.length < 4 || !/^[A-Za-z0-9+/=_-]+$/.test(cleaned)) {
    return undefined;
  }
  try {
    const normalized = cleaned.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    return Buffer.from(padded, "base64").toString("utf8");
  } catch {
    return undefined;
  }
}

function extractBasicAuthPayloads(value: string): string[] {
  const results: string[] = [];
  const trimmed = value.trim();
  const direct = /^basic[\s:]+(.+)$/i.exec(trimmed);
  if (direct && direct[1]) {
    const decoded = decodeBase64Payload(direct[1]);
    if (decoded) {
      results.push(decoded);
    }
  }
  const embeddedRegex = /\bbasic[\s:]+["']?([A-Za-z0-9+/=_-]{8,})["']?/gi;
  let m: RegExpExecArray | null;
  while ((m = embeddedRegex.exec(value)) !== null) {
    if (m[1]) {
      const decoded = decodeBase64Payload(m[1]);
      if (decoded && !results.includes(decoded)) {
        results.push(decoded);
      }
    }
  }
  return results;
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
      "scopes" in jwtPayload ||
      "scp" in jwtPayload ||
      "azp" in jwtPayload ||
      "client_id" in jwtPayload ||
      "appid" in jwtPayload ||
      jwtPayload["idtyp"] === "app" ||
      ("roles" in jwtPayload && "tid" in jwtPayload) ||
      "https://api.openai.com/auth" in jwtPayload;
    const iss = typeof jwtPayload["iss"] === "string" ? jwtPayload["iss"].toLowerCase() : "";
    const isProviderOAuthIssuer =
      iss.includes("accounts.google.com") ||
      iss.includes("securetoken.google.com") ||
      iss.includes("auth.openai.com") ||
      iss.includes("auth.x.ai") ||
      iss.includes("anthropic.com") ||
      iss.includes("oauth");
    if (hasOAuthClaim || isProviderOAuthIssuer) {
      return true;
    }
  }

  return false;
}

function scanEmbeddedOAuthToken(raw: string, depth: number): boolean {
  if (looksLikeOAuthCredential(raw)) {
    return true;
  }

  if (depth < 2) {
    for (const decodedBasic of extractBasicAuthPayloads(raw)) {
      if (scanEmbeddedOAuthToken(decodedBasic, depth + 1)) {
        return true;
      }
      const unescapedBasic = percentDecodeStr(decodedBasic);
      if (unescapedBasic !== decodedBasic && scanEmbeddedOAuthToken(unescapedBasic, depth + 1)) {
        return true;
      }
    }
  }

  // Pass 1: split on separators excluding '/' so Google refresh tokens (`1//...`) remain intact.
  const segments = raw.split(/[\s;,&=#?"':{}()[\]|<>\\@!~*`$]+/);
  for (const segment of segments) {
    if (segment.length >= 5 && looksLikeOAuthCredential(segment)) {
      return true;
    }
    // Catch `1//<token>` refresh tokens embedded inside slash-delimited URL paths.
    const refreshIdx = segment.indexOf("/1//");
    if (refreshIdx !== -1) {
      const candidate = segment.slice(refreshIdx + 1);
      if (candidate.length >= 5 && looksLikeOAuthCredential(candidate)) {
        return true;
      }
    }
    // Pass 2: split on '/' to catch tokens inside URL paths or slash-delimited fields.
    if (segment.includes("/")) {
      for (const sub of segment.split("/")) {
        if (sub.length >= 5 && looksLikeOAuthCredential(sub)) {
          return true;
        }
      }
    }
  }

  return false;
}

function containsEmbeddedOAuthToken(rawValue: string | undefined): boolean {
  if (!rawValue) {
    return false;
  }
  let current = rawValue;
  for (let pass = 0; pass < 4; pass++) {
    if (scanEmbeddedOAuthToken(current, 0)) {
      return true;
    }
    const next = percentDecodeStr(current);
    if (next === current) {
      break;
    }
    current = next;
  }
  return false;
}

interface UrlInspectionResult {
  readonly oauthHit?: string;
  readonly invalidReason?: string;
}

function inspectUrlForOAuth(rawUrl: string | undefined): UrlInspectionResult {
  if (!rawUrl) {
    return {};
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    if (containsEmbeddedOAuthToken(rawUrl)) {
      return { oauthHit: "URL" };
    }
    return { invalidReason: "Malformed baseUrl in direct HTTP configuration" };
  }

  const decodedUser = percentDecodeStr(parsed.username);
  const decodedPass = percentDecodeStr(parsed.password);
  if (containsEmbeddedOAuthToken(decodedUser) || containsEmbeddedOAuthToken(decodedPass)) {
    return { oauthHit: "URL credentials" };
  }

  const decodedPath = percentDecodeStr(parsed.pathname);
  if (containsEmbeddedOAuthToken(decodedPath)) {
    return { oauthHit: "URL path" };
  }
  for (const seg of parsed.pathname.split("/")) {
    if (!seg) continue;
    const decodedSeg = percentDecodeStr(seg);
    if (containsEmbeddedOAuthToken(decodedSeg)) {
      return { oauthHit: "URL path" };
    }
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const decodedKey = percentDecodeStr(key);
    const decodedVal = percentDecodeStr(value);
    const lowerKey = decodedKey.toLowerCase();
    if (
      lowerKey === "access_token" ||
      lowerKey === "oauth_token" ||
      lowerKey === "id_token" ||
      containsEmbeddedOAuthToken(decodedKey) ||
      containsEmbeddedOAuthToken(decodedVal)
    ) {
      return { oauthHit: "URL query parameter" };
    }
  }

  if (parsed.hash.length > 0) {
    const decodedHash = percentDecodeStr(parsed.hash.slice(1));
    if (containsEmbeddedOAuthToken(decodedHash)) {
      return { oauthHit: "URL fragment" };
    }
  }

  if (parsed.hash.length > 0 || rawUrl.includes("#")) {
    return { invalidReason: "Direct HTTP baseUrl must not contain a URL fragment" };
  }

  return {};
}

/**
 * Hard P0 OAuth guard for direct HTTP adapters.
 * Rejects non-allowlisted authMode/credentialType values, conflicting aliases,
 * malformed/fragment base URLs, or OAuth credentials unless unsafeAllowOAuthDirectHttp === true.
 */
export function assertDirectHttpAllowed(input: OAuthGuardInput): void {
  if (input.unsafeAllowOAuthDirectHttp === true) {
    return;
  }

  const allAuthModes = [
    input.authMode,
    input.auth_mode,
    ...(input.authModes ?? []),
  ].filter((v): v is string => v !== undefined);

  const seenAuthModes = new Set<string>();
  for (const rawMode of allAuthModes) {
    if (typeof rawMode !== "string") {
      throw new GatewayClientError(
        "oauth_direct_http_forbidden",
        "Direct HTTP inference requires authMode to be a string (\"api_key\" or \"local\").",
        { provider: input.provider, model: input.model },
      );
    }
    const normalized = rawMode.trim().toLowerCase();
    if (!ALLOWED_DIRECT_HTTP_AUTH_MODES.has(normalized)) {
      throw new GatewayClientError(
        "oauth_direct_http_forbidden",
        `Direct HTTP inference is forbidden for authMode "${rawMode}". Only "api_key" and "local" are allowed. Use the official provider SDK or unmodified CLI adapter instead.`,
        { provider: input.provider, model: input.model },
      );
    }
    seenAuthModes.add(normalized);
  }
  if (seenAuthModes.size > 1) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      "Conflicting authMode values detected in direct HTTP configuration.",
      { provider: input.provider, model: input.model },
    );
  }

  const allCredentialTypes = [
    input.credentialType,
    input.credential_type,
    ...(input.credentialTypes ?? []),
  ].filter((v): v is string => v !== undefined);

  const seenCredentialTypes = new Set<string>();
  for (const rawType of allCredentialTypes) {
    if (typeof rawType !== "string") {
      throw new GatewayClientError(
        "oauth_direct_http_forbidden",
        "Direct HTTP inference requires credentialType to be a string (\"api_key\", \"local\", or \"none\").",
        { provider: input.provider, model: input.model },
      );
    }
    const normalized = rawType.trim().toLowerCase();
    if (!ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES.has(normalized)) {
      throw new GatewayClientError(
        "oauth_direct_http_forbidden",
        `Direct HTTP inference is forbidden for credentialType "${rawType}". Only "api_key", "local", and "none" are allowed. Use the official provider SDK or unmodified CLI adapter instead.`,
        { provider: input.provider, model: input.model },
      );
    }
    seenCredentialTypes.add(normalized);
  }
  if (seenCredentialTypes.size > 1) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      "Conflicting credentialType values detected in direct HTTP configuration.",
      { provider: input.provider, model: input.model },
    );
  }

  if (containsEmbeddedOAuthToken(input.apiKey)) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      "Detected an OAuth token in direct HTTP configuration. Direct HTTP calls with OAuth credentials are forbidden.",
      { provider: input.provider, model: input.model },
    );
  }

  const urlResult = inspectUrlForOAuth(input.baseUrl);
  if (urlResult.oauthHit) {
    throw new GatewayClientError(
      "oauth_direct_http_forbidden",
      `Detected an OAuth token in ${urlResult.oauthHit}. Direct HTTP calls with OAuth credentials are forbidden.`,
      { provider: input.provider, model: input.model },
    );
  }
  if (urlResult.invalidReason) {
    throw new GatewayClientError("invalid_request", urlResult.invalidReason, {
      provider: input.provider,
      model: input.model,
    });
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
