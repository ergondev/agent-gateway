from __future__ import annotations

import asyncio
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
    r"(\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer\s+)?)\S+",
    re.IGNORECASE,
)
_API_KEY_HEADER_RE = re.compile(
    r"(\b(?:x-api-key|x-goog-api-key|api-key)\s*:\s*)\S+",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"(\bbearer\s+)[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-(?:oat|ort|api\d*)|proj|live|test|)[A-Za-z0-9._-]{4,}"
    r"|ya29\.[A-Za-z0-9._-]+"
    r"|gh[oups]_[A-Za-z0-9_]+"
    r"|oauth2?_[A-Za-z0-9._-]+"
    r"|aisg_[A-Za-z0-9._-]+"
    r"|AIza[A-Za-z0-9_-]{10,})\b"
)


def redact_secrets(
    text: str,
    extra_secrets: Iterable[str | None] | None = None,
) -> str:
    result = text
    if extra_secrets is not None:
        for secret in extra_secrets:
            if secret and len(secret) >= 4:
                result = result.replace(secret, "[REDACTED]")
                trimmed = secret.strip()
                if len(trimmed) >= 4 and trimmed != secret:
                    result = result.replace(trimmed, "[REDACTED]")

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
        if redacted == error.message:
            return error
        return GatewayClientError(
            error.code,
            redacted,
            provider=error.provider or provider,
            model=error.model or model,
            status_code=error.status_code,
            retryable=error.retryable,
        )

    if isinstance(error, asyncio.CancelledError):
        return GatewayClientError(
            "cancelled",
            "Request cancelled",
            provider=provider,
            model=model,
        )

    if isinstance(error, TimeoutError):
        safe_msg = redact_secrets(str(error) or "Request timed out", secrets)
        return GatewayClientError(
            "timeout",
            safe_msg,
            provider=provider,
            model=model,
        )

    if isinstance(error, BaseException):
        safe_message = redact_secrets(str(error) or "", secrets)
        lower = safe_message.lower()
        if "rate limit" in lower or "429" in lower:
            return GatewayClientError("rate_limited", safe_message, provider=provider, model=model)
        if "overload" in lower or "529" in lower:
            return GatewayClientError("overload", safe_message, provider=provider, model=model)
        if (
            "unauthorized" in lower
            or "authentication" in lower
            or "invalid api key" in lower
        ):
            return GatewayClientError("auth_failed", safe_message, provider=provider, model=model)
        if "timeout" in lower or "timed out" in lower:
            return GatewayClientError("timeout", safe_message, provider=provider, model=model)
        return GatewayClientError(
            fallback_code,
            safe_message or "Upstream provider error",
            provider=provider,
            model=model,
        )

    return GatewayClientError(
        fallback_code,
        redact_secrets(error, secrets) if isinstance(error, str) else "Unknown upstream error",
        provider=provider,
        model=model,
    )
