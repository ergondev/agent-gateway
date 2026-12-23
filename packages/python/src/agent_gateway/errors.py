from __future__ import annotations

import asyncio
import base64
import re
from collections.abc import Iterable
from typing import Literal, TypeAlias

GatewayErrorCode: TypeAlias = Literal[
    "oauth_direct_http_forbidden",
    "cancelled",
    "timeout",
    "rate_limited",
    "overload",
    "auth_failed",
    "provider_unavailable",
    "invalid_request",
    "upstream_error",
]

_RETRYABLE_DEFAULTS: dict[GatewayErrorCode, bool] = {
    "oauth_direct_http_forbidden": False,
    "cancelled": False,
    "timeout": True,
    "rate_limited": True,
    "overload": True,
    "auth_failed": False,
    "provider_unavailable": True,
    "invalid_request": False,
    "upstream_error": True,
}


class GatewayClientError(Exception):
    def __init__(
        self,
        code: GatewayErrorCode,
        message: str,
        *,
        provider: str | None = None,
        model: str | None = None,
        status_code: int | None = None,
        retryable: bool | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.code: GatewayErrorCode = code
        self.message: str = message
        self.provider: str | None = provider
        self.model: str | None = model
        self.status_code: int | None = status_code
        self.retryable: bool = _RETRYABLE_DEFAULTS[code] if retryable is None else retryable
        if cause is not None:
            self.__cause__ = cause


def is_gateway_client_error(value: object) -> bool:
    return isinstance(value, GatewayClientError)


def classify_http_status(status: int) -> GatewayErrorCode:
    if status in (401, 403):
        return "auth_failed"
    if status == 429:
        return "rate_limited"
    if status in (503, 529):
        return "overload"
    if status in (408, 504):
        return "timeout"
    if status in (400, 404, 422):
        return "invalid_request"
    return "upstream_error"


_URL_USERINFO_RE = re.compile(r"([a-z][a-z0-9+.-]*://)([^/@\s:]+):([^/@\s]+)@", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(
    r"(\b(?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic)\s+)?)\S+",
    re.IGNORECASE,
)
_API_KEY_HEADER_RE = re.compile(
    r"(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_AUTH_SCHEME_VALUE_RE = re.compile(r"^(bearer|basic|token|apikey)\s+(.+)$", re.IGNORECASE)
_PROVIDER_TOKEN_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])(?:"
    r"sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}"
    r"|xai-[A-Za-z0-9._-]{4,}"
    r"|ya29\.[A-Za-z0-9._-]+"
    r"|1//[A-Za-z0-9._-]{4,}"
    r"|gh[oupsr]_[A-Za-z0-9_]+"
    r"|github_pat_[A-Za-z0-9_]+"
    r"|oauth2?_[A-Za-z0-9._-]+"
    r"|aisg_[A-Za-z0-9._-]+"
    r"|AIza[A-Za-z0-9_-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}"
    r")(?![A-Za-z0-9._-]))"
)


def _expand_secrets(extra_secrets: Iterable[str | None] | None) -> list[str]:
    if extra_secrets is None:
        return []
    seen: set[str] = set()
    for secret in extra_secrets:
        if not secret or len(secret) < 4:
            continue
        seen.add(secret)
        trimmed = secret.strip()
        if len(trimmed) >= 4:
            seen.add(trimmed)
        match = _AUTH_SCHEME_VALUE_RE.match(trimmed)
        if match:
            scheme = match.group(1).lower()
            bare = match.group(2).strip()
            if len(bare) >= 4:
                seen.add(bare)
            if scheme == "basic":
                try:
                    normalized = bare.replace("-", "+").replace("_", "/")
                    padded = normalized + ("=" * ((-len(normalized)) % 4))
                    decoded = base64.b64decode(padded.encode("ascii"), validate=False).decode(
                        "utf-8", errors="ignore"
                    )
                    if ":" in decoded:
                        _, password = decoded.split(":", 1)
                        if len(password) >= 4:
                            seen.add(password)
                except Exception:
                    pass
    return sorted(seen, key=len, reverse=True)


def redact_secrets(
    text: str,
    extra_secrets: Iterable[str | None] | None = None,
) -> str:
    result = text
    for secret in _expand_secrets(extra_secrets):
        result = result.replace(secret, "[REDACTED]")

    result = _URL_USERINFO_RE.sub(r"\1[REDACTED]:[REDACTED]@", result)
    result = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", result)
    result = _API_KEY_HEADER_RE.sub(r"\1[REDACTED]", result)
    result = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", result)
    result = _PROVIDER_TOKEN_RE.sub("[REDACTED]", result)
    return result


def normalize_error(
    error: BaseException | object,
    *,
    provider: str | None = None,
    model: str | None = None,
    fallback_code: GatewayErrorCode = "upstream_error",
    secrets: Iterable[str | None] | None = None,
) -> GatewayClientError:
    if isinstance(error, GatewayClientError):
        redacted = redact_secrets(error.message, secrets)
        if redacted == error.message and error.__cause__ is None and error.__context__ is None:
            return error
        sanitized = GatewayClientError(
            error.code,
            redacted,
            provider=error.provider or provider,
            model=error.model or model,
            status_code=error.status_code,
            retryable=error.retryable,
        )
        sanitized.__suppress_context__ = True
        return sanitized

    if isinstance(error, asyncio.CancelledError):
        err = GatewayClientError(
            "cancelled",
            "Request cancelled",
            provider=provider,
            model=model,
        )
        err.__suppress_context__ = True
        return err

    if isinstance(error, TimeoutError):
        safe_msg = redact_secrets(str(error) or "Request timed out", secrets)
        err = GatewayClientError(
            "timeout",
            safe_msg,
            provider=provider,
            model=model,
        )
        err.__suppress_context__ = True
        return err

    if isinstance(error, BaseException):
        safe_message = redact_secrets(str(error) or "", secrets)
        lower = safe_message.lower()
        code: GatewayErrorCode = fallback_code
        if "rate limit" in lower or "429" in lower:
            code = "rate_limited"
        elif "overload" in lower or "529" in lower:
            code = "overload"
        elif (
            "unauthorized" in lower
            or "authentication" in lower
            or "invalid api key" in lower
        ):
            code = "auth_failed"
        elif "timeout" in lower or "timed out" in lower:
            code = "timeout"
        err = GatewayClientError(
            code,
            safe_message or "Upstream provider error",
            provider=provider,
            model=model,
        )
        err.__suppress_context__ = True
        return err

    err = GatewayClientError(
        fallback_code,
        redact_secrets(error, secrets) if isinstance(error, str) else "Unknown upstream error",
        provider=provider,
        model=model,
    )
    err.__suppress_context__ = True
    return err
