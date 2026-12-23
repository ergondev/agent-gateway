from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..errors import GatewayClientError

OAUTH_TOKEN_PREFIXES: tuple[str, ...] = (
    "sk-ant-oat",
    "sk-ant-ort",
    "ya29.",
    "oauth_",
    "oauth2_",
    "gho_",
    "ghu_",
    "aisg_",
)

_BEARER_PREFIX_RE = re.compile(r"^bearer\s+", re.IGNORECASE)
_SEGMENT_SPLIT_RE = re.compile(r"[;\s,&=#?]+")


def _strip_bearer_prefix(value: str) -> str:
    trimmed = value.strip()
    if _BEARER_PREFIX_RE.match(trimmed):
        return _BEARER_PREFIX_RE.sub("", trimmed).strip()
    return trimmed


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


def looks_like_oauth_credential(raw_value: str | None) -> bool:
    if not raw_value:
        return False
    token = _strip_bearer_prefix(raw_value)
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
                "auth.openai.com",
                "anthropic.com",
                "oauth",
            )
        )
        if has_oauth_claim or is_provider_oauth_issuer:
            return True

    return False


def _contains_embedded_oauth_token(raw_value: str | None) -> bool:
    if not raw_value:
        return False
    if looks_like_oauth_credential(raw_value):
        return True
    for segment in _SEGMENT_SPLIT_RE.split(raw_value):
        if len(segment) >= 6 and looks_like_oauth_credential(segment):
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
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            lower_key = key.lower()
            if lower_key in ("access_token", "oauth_token", "id_token") or _contains_embedded_oauth_token(
                value
            ):
                return f'URL query parameter "{key}"'
        if parsed.fragment and _contains_embedded_oauth_token(parsed.fragment):
            return "URL fragment"
    except Exception:
        if _contains_embedded_oauth_token(raw_url):
            return "URL"
    return None


def assert_direct_http_allowed(
    *,
    provider: str,
    model: str | None = None,
    auth_mode: str | None = None,
    credential_type: str | None = None,
    credential_types: Sequence[str | None] | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    headers: Mapping[str, str] | None = None,
    unsafe_allow_oauth_direct_http: bool = False,
) -> None:
    """Hard P0 OAuth guard for direct HTTP adapters.

    Rejects auth_mode="oauth", OAuth credential_type, or OAuth tokens in API key,
    any HTTP header, or URL unless unsafe_allow_oauth_direct_http=True.
    """
    if unsafe_allow_oauth_direct_http is True:
        return

    normalized_auth_mode = auth_mode.strip().lower() if isinstance(auth_mode, str) else None
    if normalized_auth_mode == "oauth":
        raise GatewayClientError(
            "oauth_direct_http_forbidden",
            'Direct HTTP inference is forbidden for auth_mode "oauth". Use the official provider SDK or unmodified CLI adapter instead.',
            provider=provider,
            model=model,
        )

    all_credential_types: list[str | None] = [credential_type]
    if credential_types is not None:
        all_credential_types.extend(credential_types)
    for raw_type in all_credential_types:
        normalized_type = raw_type.strip().lower() if isinstance(raw_type, str) else None
        if normalized_type in ("oauth", "oauth2"):
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                "Direct HTTP inference is forbidden for OAuth credentials. Use the official provider SDK or unmodified CLI adapter instead.",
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

    if headers is not None:
        for header_name, header_value in headers.items():
            if _contains_embedded_oauth_token(header_value):
                raise GatewayClientError(
                    "oauth_direct_http_forbidden",
                    f'Detected an OAuth token in HTTP header "{header_name}". Direct HTTP calls with OAuth credentials are forbidden.',
                    provider=provider,
                    model=model,
                )
