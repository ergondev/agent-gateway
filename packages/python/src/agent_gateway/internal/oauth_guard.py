from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from ..errors import GatewayClientError

OAUTH_TOKEN_PREFIXES: tuple[str, ...] = (
    "sk-ant-oat",
    "sk-ant-ort",
    "ya29.",
    "1//",
    "oauth_",
    "oauth2_",
    "gho_",
    "ghu_",
    "ghr_",
    "aisg_",
)

ALLOWED_DIRECT_HTTP_AUTH_MODES: frozenset[str] = frozenset({"api_key", "local"})
ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES: frozenset[str] = frozenset({"api_key", "local", "none"})

_STRIP_EDGE_CHARS = " \t\r\n\v\f\"'\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f\ufeff\u200b\u200c\u200d\u2060"
_BEARER_PREFIX_RE = re.compile(r"^bearer\s+", re.IGNORECASE)
_BASIC_AUTH_RE = re.compile(r"(?i)(?:^|[\s;,\"'=&])basic\s+([A-Za-z0-9+/=_-]{4,})")
# Keep '/' intact in primary split so '1//' Google refresh tokens stay whole.
_PRIMARY_SEGMENT_SPLIT_RE = re.compile(
    r"""[;\s,&=#?"':\\|<>()\[\]{}\x00-\x1f\x7f\ufeff\u200b-\u200d\u2060]+"""
)
_SLASH_SPLIT_RE = re.compile(r"/+")
_GOOGLE_REFRESH_INLINE_RE = re.compile(r"(?:^|[\s\"'=:;,?&/#])1//[A-Za-z0-9._-]{4,}")
_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {"access_token", "oauth_token", "id_token", "refresh_token"}
)


def _strip_bearer_and_noise(value: str) -> str:
    cleaned = value.strip(_STRIP_EDGE_CHARS)
    while _BEARER_PREFIX_RE.match(cleaned):
        cleaned = _BEARER_PREFIX_RE.sub("", cleaned, count=1).strip(_STRIP_EDGE_CHARS)
    return cleaned


def _decode_jwt_payload(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload_segment = parts[1]
    if len(payload_segment) < 4:
        return None
    try:
        normalized = payload_segment.replace("-", "+").replace("_", "/")
        pad_len = (-len(normalized)) % 4
        padded = normalized + ("=" * pad_len)
        decoded = base64.b64decode(padded.encode("ascii"), validate=False).decode("utf-8")
        parsed = json.loads(decoded)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        return None
    return None


def _decode_basic_token(b64_token: str) -> str | None:
    try:
        normalized = b64_token.strip().replace("-", "+").replace("_", "/")
        pad_len = (-len(normalized)) % 4
        padded = normalized + ("=" * pad_len)
        raw = base64.b64decode(padded.encode("ascii"), validate=False)
        if not raw:
            return None
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _unquote_variants(value: str) -> list[str]:
    variants = [value]
    current = value
    for _ in range(2):
        decoded = unquote(current)
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    return variants


def looks_like_oauth_credential(raw_value: str | None) -> bool:
    if not raw_value:
        return False
    token = _strip_bearer_and_noise(raw_value)
    if not token:
        return False
    lower = token.lower()
    for prefix in OAUTH_TOKEN_PREFIXES:
        if lower.startswith(prefix):
            return True

    jwt_payload = _decode_jwt_payload(token)
    if jwt_payload is not None:
        has_oauth_claim = any(
            claim in jwt_payload
            for claim in (
                "scope",
                "scopes",
                "scp",
                "azp",
                "client_id",
                "https://api.openai.com/auth",
            )
        )
        iss = jwt_payload.get("iss")
        iss_lower = iss.lower() if isinstance(iss, str) else ""
        is_provider_oauth_issuer = any(
            marker in iss_lower
            for marker in (
                "accounts.google.com",
                "securetoken.google.com",
                "auth.openai.com",
                "auth.x.ai",
                "anthropic.com",
                "oauth",
            )
        )
        if has_oauth_claim or is_provider_oauth_issuer:
            return True

    return False


def _contains_embedded_oauth_token(raw_value: str | None, *, _depth: int = 0) -> bool:
    if not raw_value:
        return False
    for candidate in _unquote_variants(raw_value):
        if looks_like_oauth_credential(candidate):
            return True
        if _GOOGLE_REFRESH_INLINE_RE.search(candidate):
            return True
        if _depth < 2:
            for match in _BASIC_AUTH_RE.finditer(candidate):
                decoded_basic = _decode_basic_token(match.group(1))
                if decoded_basic and _contains_embedded_oauth_token(
                    decoded_basic, _depth=_depth + 1
                ):
                    return True
        for segment in _PRIMARY_SEGMENT_SPLIT_RE.split(candidate):
            if len(segment) >= 4 and looks_like_oauth_credential(segment):
                return True
            if "/" in segment:
                for sub in _SLASH_SPLIT_RE.split(segment):
                    if len(sub) >= 4 and looks_like_oauth_credential(sub):
                        return True
    return False


def _inspect_url_for_oauth(raw_url: str | None) -> str | None:
    if not raw_url:
        return None
    try:
        parsed = urlsplit(raw_url)
        if _contains_embedded_oauth_token(parsed.username) or _contains_embedded_oauth_token(
            parsed.password
        ):
            return "URL credentials"
        if parsed.path and _contains_embedded_oauth_token(parsed.path):
            return "URL path"
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            lower_key = key.strip().lower()
            if lower_key in _SENSITIVE_QUERY_KEYS or _contains_embedded_oauth_token(key):
                return f'URL query parameter "{key}"'
            if _contains_embedded_oauth_token(value):
                return f'URL query parameter "{key}"'
        if parsed.query and _contains_embedded_oauth_token(parsed.query):
            return "URL query"
        if parsed.fragment and _contains_embedded_oauth_token(parsed.fragment):
            return "URL fragment"
    except Exception:
        if _contains_embedded_oauth_token(raw_url):
            return "URL"
    return None


def _iter_header_items(
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None,
) -> Iterable[tuple[str, str]]:
    if headers is None:
        return ()
    if isinstance(headers, Mapping):
        return headers.items()
    return headers


def assert_direct_http_allowed(
    *,
    provider: str,
    model: str | None = None,
    auth_mode: str | None = None,
    credential_type: str | None = None,
    credential_types: Sequence[object] | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None = None,
    unsafe_allow_oauth_direct_http: bool = False,
) -> None:
    """Hard P0 OAuth guard for direct HTTP adapters.

    Enforces strict allowlists for auth_mode ("api_key", "local") and credential_type
    ("api_key", "local", "none"), and rejects OAuth tokens in API key, any HTTP header,
    Basic auth, cookies, or URL unless unsafe_allow_oauth_direct_http=True.
    """
    if unsafe_allow_oauth_direct_http is True:
        return

    if auth_mode is not None:
        normalized_auth_mode = auth_mode.strip().lower() if isinstance(auth_mode, str) else ""
        if normalized_auth_mode not in ALLOWED_DIRECT_HTTP_AUTH_MODES:
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                f'Direct HTTP inference is forbidden for auth_mode "{auth_mode}". '
                'Only "api_key" and "local" are allowed; use the official provider SDK or unmodified CLI adapter instead.',
                provider=provider,
                model=model,
            )

    all_credential_types: list[object] = [credential_type]
    if credential_types is not None:
        all_credential_types.extend(credential_types)
    for raw_type in all_credential_types:
        if raw_type is None:
            continue
        normalized_type = raw_type.strip().lower() if isinstance(raw_type, str) else ""
        if normalized_type not in ALLOWED_DIRECT_HTTP_CREDENTIAL_TYPES:
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                "Direct HTTP inference is forbidden for non-API-key credentials. "
                'Only credential_type "api_key", "local", or "none" is allowed; use the official provider SDK or unmodified CLI adapter instead.',
                provider=provider,
                model=model,
            )

    if _contains_embedded_oauth_token(api_key):
        raise GatewayClientError(
            "oauth_direct_http_forbidden",
            "Detected an OAuth token in direct HTTP configuration. Direct HTTP calls with OAuth credentials are forbidden.",
            provider=provider,
            model=model,
        )

    url_hit = _inspect_url_for_oauth(base_url)
    if url_hit is not None:
        raise GatewayClientError(
            "oauth_direct_http_forbidden",
            f"Detected an OAuth token in {url_hit}. Direct HTTP calls with OAuth credentials are forbidden.",
            provider=provider,
            model=model,
        )

    for header_name, header_value in _iter_header_items(headers):
        if _contains_embedded_oauth_token(header_value):
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                f'Detected an OAuth token in HTTP header "{header_name}". Direct HTTP calls with OAuth credentials are forbidden.',
                provider=provider,
                model=model,
            )
