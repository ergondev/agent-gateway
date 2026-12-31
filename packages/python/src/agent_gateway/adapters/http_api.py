from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import re
import socket
import unicodedata
import zlib
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, TypeAlias
from urllib.parse import quote, unquote, urlsplit

import httpx

from ..contract import (
    AuthMode,
    ClockFn,
    FinishReason,
    InferenceRequest,
    TimingMetrics,
    ToolCall,
    UsageMetrics,
    UsagePatch,
)
from ..errors import (
    GatewayClientError,
    classify_http_status,
    normalize_error,
    redact_secrets,
)
from ..events import StreamEvent, create_event_factory
from ..internal.abort import AbortedOperationError, ManagedCancellation
from ..internal.messages import (
    content_to_plain_text,
    normalize_messages,
    safe_parse_json,
    validate_inference_request,
)
from ..internal.oauth_guard import assert_direct_http_allowed
from ..internal.sse import (
    DEFAULT_MAX_EVENT_BYTES,
    DEFAULT_MAX_LINE_BYTES,
    parse_sse_stream,
)
from ..internal.usage import (
    ModelPricing,
    compute_cost_usd_micros,
    empty_usage,
    merge_usage,
)

HttpProtocolDialect: TypeAlias = Literal["openai", "anthropic", "gemini"]

DEFAULT_MAX_ERROR_BODY_BYTES = 8_192
DEFAULT_MAX_TOOL_ARGS_BYTES = 1_048_576

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "192.0.0.192",
        "fd00:ec2::254",
        "[fd00:ec2::254]",
        "fd20:ce::254",
        "[fd20:ce::254]",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_BLOCKED_EXACT_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
        ipaddress.IPv4Address("100.100.100.200"),
        ipaddress.IPv4Address("192.0.0.192"),
        ipaddress.IPv6Address("fd00:ec2::254"),
        ipaddress.IPv6Address("fd20:ce::254"),
    }
)

_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_NUMERIC_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
_IDEOGRAPHIC_DOTS_TABLE = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

_NON_SECRET_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "content-type",
        "content-length",
        "accept",
        "accept-encoding",
        "user-agent",
        "host",
        "connection",
        "anthropic-version",
    }
)

_DEFAULT_ENDPOINTS: dict[str, tuple[str, HttpProtocolDialect]] = {
    "openai": ("https://api.openai.com/v1", "openai"),
    "anthropic": ("https://api.anthropic.com", "anthropic"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta", "gemini"),
    "xai": ("https://api.x.ai/v1", "openai"),
    "zai": ("https://api.z.ai/api/paas/v4", "openai"),
    "opencode": ("https://opencode.ai/zen/v1", "openai"),
    "subq": ("https://api.subq.ai/v1", "openai"),
    "bedrock-mantle": ("https://bedrock-mantle.us-east-1.amazonaws.com/v1", "openai"),
    "local": ("http://127.0.0.1:11434/v1", "openai"),
}

HTTP_SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "openai",
    "anthropic",
    "gemini",
    "xai",
    "zai",
    "opencode",
    "subq",
    "bedrock-mantle",
    "local",
)


@dataclass(frozen=True, slots=True)
class HttpProviderEndpointConfig:
    base_url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    dialect: HttpProtocolDialect | None = None
    headers: Mapping[str, str] | None = field(default=None, repr=False)
    credential_type: str | None = None
    anthropic_version: str | None = None
    is_gateway: bool | None = None


@dataclass(frozen=True, slots=True)
class HttpApiAdapterOptions:
    """Configuration for direct HTTP API adapter (genuine paid API keys & local endpoints only)."""

    providers: Mapping[str, HttpProviderEndpointConfig] | None = None
    default_base_url: str | None = None
    default_api_key: str | None = field(default=None, repr=False)
    default_dialect: HttpProtocolDialect | None = None
    default_headers: Mapping[str, str] | None = field(default=None, repr=False)
    default_is_gateway: bool = False
    pricing: Mapping[str, ModelPricing] | None = None
    unsafe_allow_oauth_direct_http: bool = False
    allow_per_request_base_url: bool = False
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    max_event_bytes: int = DEFAULT_MAX_EVENT_BYTES
    max_error_body_bytes: int = DEFAULT_MAX_ERROR_BODY_BYTES
    max_tool_args_bytes: int = DEFAULT_MAX_TOOL_ARGS_BYTES
    transport: httpx.AsyncBaseTransport | None = None
    client: httpx.AsyncClient | None = None
    clock: ClockFn | None = None


@dataclass(frozen=True, slots=True)
class _ResolvedEndpoint:
    base_url: str
    dialect: HttpProtocolDialect
    api_key: str | None = field(repr=False)
    headers: dict[str, str] = field(repr=False)
    credential_types: tuple[object, ...]
    anthropic_version: str
    is_gateway: bool = False


_MAX_ATTRIBUTION_HEADER_BYTES = 128
_ALLOWED_ATTRIBUTION_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _validate_attribution_header_value(
    header_name: str,
    raw_value: str,
    *,
    provider: str,
    model: str,
) -> str | None:
    if _CONTROL_CHAR_RE.search(raw_value):
        raise GatewayClientError(
            "invalid_request",
            f'Invalid attribution header "{header_name}": contains forbidden control or newline character',
            provider=provider,
            model=model,
        )
    trimmed = raw_value.strip()
    if not trimmed:
        return None
    if len(trimmed.encode("utf-8")) > _MAX_ATTRIBUTION_HEADER_BYTES:
        raise GatewayClientError(
            "invalid_request",
            f'Invalid attribution header "{header_name}": exceeds max length of {_MAX_ATTRIBUTION_HEADER_BYTES} bytes',
            provider=provider,
            model=model,
        )
    if not _ALLOWED_ATTRIBUTION_RE.match(trimmed):
        raise GatewayClientError(
            "invalid_request",
            f'Invalid attribution header "{header_name}": may only contain printable ASCII slug characters [A-Za-z0-9._:/-]',
            provider=provider,
            model=model,
        )
    return trimmed


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip in _BLOCKED_EXACT_IPS or ip.is_link_local:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _is_blocked_ip(ip.ipv4_mapped):
            return True
        if ip.sixtofour is not None and _is_blocked_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and (
            _is_blocked_ip(ip.teredo[0]) or _is_blocked_ip(ip.teredo[1])
        ):
            return True
        if ip in _NAT64_WELL_KNOWN_NET or ip in _NAT64_LOCAL_NET:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if _is_blocked_ip(embedded_v4):
                return True
        # Legacy IPv4-compatible IPv6 (::a.b.c.d)
        raw_int = int(ip)
        if (raw_int >> 32) == 0 and (raw_int & 0xFFFFFFFF) > 1:
            compat_v4 = ipaddress.IPv4Address(raw_int & 0xFFFFFFFF)
            if _is_blocked_ip(compat_v4):
                return True
    return False


def _is_noncanonical_ipv4_literal(host: str) -> bool:
    if not host or ":" in host:
        return False
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return False
    if not all(_NUMERIC_IPV4_PART_RE.match(p) for p in parts):
        return False
    try:
        canonical = str(ipaddress.IPv4Address(host))
    except ValueError:
        return True
    return host != canonical


def _is_blocked_metadata_host(hostname: str) -> bool:
    raw_stripped = hostname.strip()
    if not raw_stripped:
        return True

    unbracketed_raw = (
        raw_stripped[1:-1]
        if raw_stripped.startswith("[") and raw_stripped.endswith("]")
        else raw_stripped
    )

    # Check percent-encoded hostnames (e.g. 169%2e254%2e169%2e254) and IPv6 zone IDs.
    if "%" in unbracketed_raw:
        if ":" in unbracketed_raw:
            base_v6 = unbracketed_raw.split("%", 1)[0]
            try:
                if _is_blocked_ip(ipaddress.ip_address(base_v6)):
                    return True
            except ValueError:
                return True
        decoded = unquote(unbracketed_raw)
        if decoded != unbracketed_raw:
            return True

    lower_raw = unbracketed_raw.lower().rstrip(".")
    if lower_raw in _BLOCKED_METADATA_HOSTS:
        return True

    # Normalize fullwidth digits and ideographic dots (U+3002, U+FF0E, U+FF61, U+FF10..U+FF19).
    nfkc = unicodedata.normalize("NFKC", unbracketed_raw).translate(_IDEOGRAPHIC_DOTS_TABLE)
    nfkc_lower = nfkc.lower().rstrip(".")
    if nfkc_lower in _BLOCKED_METADATA_HOSTS:
        return True

    candidates: list[str] = [lower_raw, nfkc_lower]
    try:
        idna_ascii = nfkc_lower.encode("idna").decode("ascii").lower().rstrip(".")
        if idna_ascii in _BLOCKED_METADATA_HOSTS:
            return True
        candidates.append(idna_ascii)
    except Exception:
        pass

    has_non_ascii_or_compat = nfkc != unbracketed_raw

    for candidate in candidates:
        if not candidate:
            continue
        if _is_noncanonical_ipv4_literal(candidate):
            return True
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if _is_blocked_ip(ip):
            return True
        # Reject obfuscated IPv4 literals using fullwidth digits/dots even for non-metadata IPs.
        if isinstance(ip, ipaddress.IPv4Address) and (
            has_non_ascii_or_compat or unbracketed_raw != str(ip)
        ):
            return True

    return False


async def _validate_resolved_host_ips(
    hostname: str,
    port: int,
    *,
    cancellation: ManagedCancellation,
    provider: str,
    model: str,
) -> None:
    unbracketed = (
        hostname[1:-1] if hostname.startswith("[") and hostname.endswith("]") else hostname
    )
    try:
        ip = ipaddress.ip_address(unbracketed.split("%", 1)[0])
    except ValueError:
        ip = None

    if ip is not None:
        if _is_blocked_ip(ip):
            raise GatewayClientError(
                "invalid_request",
                f'Blocked cloud metadata IP for provider "{provider}"',
                provider=provider,
                model=model,
            )
        return

    try:
        ascii_host = (
            unicodedata.normalize("NFKC", unbracketed)
            .translate(_IDEOGRAPHIC_DOTS_TABLE)
            .encode("idna")
            .decode("ascii")
        )
    except Exception:
        ascii_host = unbracketed

    loop = asyncio.get_running_loop()
    try:
        infos = await cancellation.await_or_abort(
            loop.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
        )
    except OSError:
        # Unresolvable test/mock domains or DNS failure are left to the transport layer.
        return

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if _is_blocked_ip(resolved_ip):
            raise GatewayClientError(
                "invalid_request",
                f'Blocked cloud metadata IP resolved for host "{hostname}" on provider "{provider}"',
                provider=provider,
                model=model,
            )


def _origin_tuple(raw_url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(raw_url)
    except Exception:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else 0
    return (scheme, host, port)


def _parse_and_validate_base_url(
    raw_url: str,
    *,
    provider: str,
    model: str,
) -> tuple[str, int]:
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except Exception:
        raise GatewayClientError(
            "invalid_request",
            f'Invalid HTTP base_url for provider "{provider}"',
            provider=provider,
            model=model,
        ) from None

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise GatewayClientError(
            "invalid_request",
            f'Unsupported HTTP base_url scheme "{parsed.scheme}" for provider "{provider}"',
            provider=provider,
            model=model,
        )

    if _is_blocked_metadata_host(parsed.hostname):
        raise GatewayClientError(
            "invalid_request",
            f'Blocked cloud metadata host in base_url for provider "{provider}"',
            provider=provider,
            model=model,
        )

    resolved_port = port if port is not None else (443 if scheme == "https" else 80)
    return parsed.hostname, resolved_port


def _inspect_client_auth_and_collect_headers(
    http_client: httpx.AsyncClient,
    *,
    provider: str,
    model: str,
    unsafe_allow_oauth_direct_http: bool,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Inspects an injected client's auth and cookies before any request is sent."""
    extra_guard_headers: list[tuple[str, str]] = []
    extra_secrets: list[str] = []

    for cookie in http_client.cookies.jar:
        c_name = cookie.name or ""
        c_val = cookie.value or ""
        if c_val:
            extra_guard_headers.append(("Cookie", f"{c_name}={c_val}"))
            if len(c_val) >= 6:
                extra_secrets.append(c_val)

    client_auth = http_client.auth
    if client_auth is None:
        return extra_guard_headers, extra_secrets

    if type(client_auth) is httpx.BasicAuth:
        auth_header = getattr(client_auth, "_auth_header", None)
        if isinstance(auth_header, str) and auth_header:
            extra_guard_headers.append(("Authorization", auth_header))
            extra_secrets.append(auth_header)
            return extra_guard_headers, extra_secrets
        if not unsafe_allow_oauth_direct_http:
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                "Opaque BasicAuth on injected httpx.AsyncClient is forbidden on direct HTTP.",
                provider=provider,
                model=model,
            )
        return extra_guard_headers, extra_secrets

    if type(client_auth) is httpx.DigestAuth:
        raw_user = getattr(client_auth, "_username", None)
        raw_pass = getattr(client_auth, "_password", None)
        if isinstance(raw_user, (str, bytes)) and isinstance(raw_pass, (str, bytes)):
            user_str = (
                raw_user.decode("utf-8", errors="replace")
                if isinstance(raw_user, bytes)
                else raw_user
            )
            pass_str = (
                raw_pass.decode("utf-8", errors="replace")
                if isinstance(raw_pass, bytes)
                else raw_pass
            )
            extra_guard_headers.append(("Authorization", f"{user_str}:{pass_str}"))
            if len(pass_str) >= 4:
                extra_secrets.append(pass_str)
            return extra_guard_headers, extra_secrets
        if not unsafe_allow_oauth_direct_http:
            raise GatewayClientError(
                "oauth_direct_http_forbidden",
                "Opaque DigestAuth on injected httpx.AsyncClient is forbidden on direct HTTP.",
                provider=provider,
                model=model,
            )
        return extra_guard_headers, extra_secrets

    if not unsafe_allow_oauth_direct_http:
        raise GatewayClientError(
            "oauth_direct_http_forbidden",
            "Unverified or custom client.auth on injected httpx.AsyncClient is forbidden on direct HTTP.",
            provider=provider,
            model=model,
        )
    return extra_guard_headers, extra_secrets


def _map_openai_finish_reason(reason: object) -> FinishReason:
    if reason == "stop":
        return "stop"
    if reason == "length":
        return "length"
    if reason in ("tool_calls", "function_call"):
        return "tool_calls"
    if reason == "content_filter":
        return "content_filter"
    return "unknown"


def _map_anthropic_stop_reason(reason: object) -> FinishReason:
    if reason in ("end_turn", "stop_sequence"):
        return "stop"
    if reason == "max_tokens":
        return "length"
    if reason == "tool_use":
        return "tool_calls"
    if reason == "refusal":
        return "content_filter"
    return "unknown"


def _map_gemini_finish_reason(reason: object) -> FinishReason:
    if reason == "STOP":
        return "stop"
    if reason == "MAX_TOKENS":
        return "length"
    if reason in ("SAFETY", "RECITATION", "PROHIBITED_CONTENT"):
        return "content_filter"
    return "unknown"


async def _read_bounded_response_text(
    response: httpx.Response,
    max_bytes: int,
    *,
    cancellation: ManagedCancellation | None = None,
) -> str:
    """Reads up to max_bytes of error response body without unbounded decompression."""
    if max_bytes <= 0:
        return ""

    cached = getattr(response, "_content", None)
    if isinstance(cached, (bytes, bytearray)):
        return bytes(cached[:max_bytes]).decode("utf-8", errors="replace")

    encoding = response.headers.get("content-encoding", "").strip().lower()
    decompressor: Any = None
    is_deflate = False
    if encoding in ("gzip", "x-gzip"):
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif encoding == "deflate":
        decompressor = zlib.decompressobj(zlib.MAX_WBITS)
        is_deflate = True
    elif encoding and encoding != "identity":
        # Unknown/unsupported compression (e.g. br/zstd): avoid unbounded bomb decompression.
        return f"[compressed {encoding} error body omitted]"

    chunks: list[bytes] = []
    total = 0
    wire_total = 0
    max_wire_bytes = max(max_bytes * 4, 65_536)

    ait = response.aiter_raw(chunk_size=4096).__aiter__()
    try:
        while total < max_bytes and wire_total < max_wire_bytes:
            if cancellation is not None:
                raw_chunk = await cancellation.await_or_abort(ait.__anext__())
            else:
                raw_chunk = await ait.__anext__()

            if not raw_chunk:
                continue
            wire_total += len(raw_chunk)
            remaining = max_bytes - total

            if decompressor is None:
                if len(raw_chunk) > remaining:
                    chunks.append(raw_chunk[:remaining])
                    total += remaining
                    break
                chunks.append(raw_chunk)
                total += len(raw_chunk)
            else:
                try:
                    out = decompressor.decompress(raw_chunk, remaining)
                except zlib.error:
                    if is_deflate and total == 0:
                        decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                        is_deflate = False
                        try:
                            out = decompressor.decompress(raw_chunk, remaining)
                        except zlib.error:
                            break
                    else:
                        break
                if out:
                    chunks.append(out)
                    total += len(out)
                if total >= max_bytes or decompressor.unconsumed_tail:
                    break
    except StopAsyncIteration:
        if decompressor is not None and total < max_bytes:
            with contextlib.suppress(zlib.error):
                flushed = decompressor.flush(max_bytes - total)
                if flushed:
                    chunks.append(flushed[: max_bytes - total])
    except AbortedOperationError:
        raise
    except Exception:
        pass
    finally:
        aclose = getattr(ait, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(Exception):
                await aclose()

    return b"".join(chunks).decode("utf-8", errors="replace")


@dataclass(slots=True)
class _PendingToolAccumulator:
    id: str
    name: str
    arg_parts: list[str] = field(default_factory=list)
    arg_bytes: int = 0

    def append_delta(
        self,
        delta: str,
        *,
        max_bytes: int,
        provider: str,
        model: str,
    ) -> None:
        if not delta:
            return
        self.arg_bytes += len(delta.encode("utf-8"))
        if self.arg_bytes > max_bytes:
            raise GatewayClientError(
                "upstream_error",
                f"Tool call arguments exceeded maximum allowed size ({max_bytes} bytes)",
                provider=provider,
                model=model,
            )
        self.arg_parts.append(delta)

    def build_json(self) -> str:
        return "".join(self.arg_parts) or "{}"


class HttpApiAdapter:
    """Direct HTTP adapter for genuine paid API keys and self-hosted/local endpoints ONLY.

    Enforces the hard P0 OAuth guard rejecting OAuth credentials or non-allowlisted auth_modes.
    """

    name: str = "http-api"
    supported_providers: tuple[str, ...] = HTTP_SUPPORTED_PROVIDERS
    supported_auth_modes: tuple[AuthMode, ...] = ("api_key", "local")

    def __init__(self, options: HttpApiAdapterOptions | None = None) -> None:
        self._options = options or HttpApiAdapterOptions()

    def _resolve_endpoint(self, request: InferenceRequest) -> _ResolvedEndpoint:
        provider = str(request.provider)
        provider_cfg = self._options.providers.get(provider) if self._options.providers else None
        defaults = _DEFAULT_ENDPOINTS.get(provider)
        adapter_opts = request.adapter_options or {}

        configured_base_url = (
            (provider_cfg.base_url if provider_cfg else None)
            or self._options.default_base_url
            or (defaults[0] if defaults else None)
        )
        raw_req_base = adapter_opts.get("base_url", adapter_opts.get("baseUrl"))
        requested_base_url = raw_req_base if isinstance(raw_req_base, str) else None

        if requested_base_url is not None and not self._options.allow_per_request_base_url:
            raise GatewayClientError(
                "invalid_request",
                "Per-request adapter_options.base_url overrides are disabled. "
                "Configure providers[id].base_url or set allow_per_request_base_url=True.",
                provider=provider,
                model=request.model,
            )

        base_url = requested_base_url if requested_base_url is not None else configured_base_url
        if not base_url:
            raise GatewayClientError(
                "invalid_request",
                f'No HTTP base_url configured for provider "{provider}"',
                provider=provider,
                model=request.model,
            )

        _parse_and_validate_base_url(base_url, provider=provider, model=request.model)

        dialect: HttpProtocolDialect = (
            (provider_cfg.dialect if provider_cfg and provider_cfg.dialect else None)
            or self._options.default_dialect
            or (defaults[1] if defaults else "openai")
        )

        # Cross-origin or unconfigured-origin per-request base_url override:
        # drop BOTH configured API key / default_api_key AND all configured headers.
        is_cross_origin_override = requested_base_url is not None and (
            configured_base_url is None
            or _origin_tuple(configured_base_url) != _origin_tuple(requested_base_url)
        )

        raw_req_key = adapter_opts.get("api_key", adapter_opts.get("apiKey"))
        requested_api_key = raw_req_key if isinstance(raw_req_key, str) else None

        configured_api_key: str | None = None
        if not is_cross_origin_override:
            if provider_cfg and provider_cfg.api_key is not None:
                configured_api_key = provider_cfg.api_key
            elif (
                self._options.default_api_key is not None
                and self._options.default_base_url is not None
                and _origin_tuple(base_url) == _origin_tuple(self._options.default_base_url)
            ):
                # Never spray default_api_key to an arbitrary unconfigured vendor endpoint.
                configured_api_key = self._options.default_api_key

        api_key = requested_api_key if requested_api_key is not None else configured_api_key

        headers: dict[str, str] = {}
        if not is_cross_origin_override:
            if self._options.default_headers:
                headers.update(self._options.default_headers)
            if provider_cfg and provider_cfg.headers:
                headers.update(provider_cfg.headers)
        req_headers = adapter_opts.get("headers")
        if isinstance(req_headers, Mapping):
            for k, v in req_headers.items():
                if isinstance(k, str) and isinstance(v, str):
                    headers[k] = v

        # Inspect BOTH credential_type and credentialType aliases (never stop at the first).
        credential_types: list[object] = []
        if provider_cfg and provider_cfg.credential_type is not None:
            credential_types.append(provider_cfg.credential_type)
        if "credential_type" in adapter_opts and adapter_opts["credential_type"] is not None:
            credential_types.append(adapter_opts["credential_type"])
        if "credentialType" in adapter_opts and adapter_opts["credentialType"] is not None:
            credential_types.append(adapter_opts["credentialType"])

        default_origin_matches_target = (
            not is_cross_origin_override
            and self._options.default_base_url is not None
            and _origin_tuple(base_url) == _origin_tuple(self._options.default_base_url)
        )
        if is_cross_origin_override:
            is_gateway = False
        elif provider_cfg is not None and provider_cfg.is_gateway is not None:
            is_gateway = provider_cfg.is_gateway
        elif default_origin_matches_target:
            is_gateway = self._options.default_is_gateway
        else:
            is_gateway = False

        return _ResolvedEndpoint(
            base_url=base_url.rstrip("/"),
            dialect=dialect,
            api_key=api_key,
            headers=headers,
            credential_types=tuple(credential_types),
            anthropic_version=(
                provider_cfg.anthropic_version
                if provider_cfg and provider_cfg.anthropic_version
                else "2023-06-01"
            ),
            is_gateway=is_gateway,
        )

    def _build_request(
        self,
        request: InferenceRequest,
        endpoint: _ResolvedEndpoint,
    ) -> tuple[str, dict[str, str], str]:
        system, messages = normalize_messages(request)
        headers: dict[str, str] = {
            "content-type": "application/json",
            "accept": "text/event-stream",
            **endpoint.headers,
        }
        lower_keys = {k.lower() for k in headers}

        if endpoint.is_gateway and request.metadata is not None:
            for header_name, raw_value in (
                ("x-gateway-project", request.metadata.project),
                ("x-gateway-issue", request.metadata.issue),
                ("x-gateway-agent", request.metadata.agent),
                ("x-gateway-session", request.metadata.session_id),
            ):
                if raw_value is None:
                    continue
                validated = _validate_attribution_header_value(
                    header_name,
                    raw_value,
                    provider=request.provider,
                    model=request.model,
                )
                if validated is not None and header_name not in lower_keys:
                    headers[header_name] = validated
                    lower_keys.add(header_name)

        if endpoint.dialect == "anthropic":
            if endpoint.api_key and "x-api-key" not in lower_keys:
                headers["x-api-key"] = endpoint.api_key
            if "anthropic-version" not in lower_keys:
                headers["anthropic-version"] = endpoint.anthropic_version
            payload: dict[str, Any] = {
                "model": request.model,
                "stream": True,
                "max_tokens": request.max_tokens if request.max_tokens is not None else 4096,
                "messages": [
                    {
                        "role": "assistant" if m.role == "assistant" else "user",
                        "content": content_to_plain_text(m.content),
                    }
                    for m in messages
                ],
            }
            if system:
                payload["system"] = system
            if request.temperature is not None:
                payload["temperature"] = request.temperature
            if request.tools:
                payload["tools"] = [
                    {
                        "name": t.name,
                        "description": t.description,
                        "input_schema": dict(t.input_schema),
                    }
                    for t in request.tools
                ]
            if request.reasoning_effort is not None and request.reasoning_effort != "none":
                payload["thinking"] = {"type": "enabled", "budget_tokens": 2048}
            url = (
                endpoint.base_url
                if endpoint.base_url.endswith("/v1/messages")
                else f"{endpoint.base_url}/v1/messages"
            )
            return url, headers, json.dumps(payload)

        if endpoint.dialect == "gemini":
            if endpoint.api_key and "x-goog-api-key" not in lower_keys:
                headers["x-goog-api-key"] = endpoint.api_key
            payload = {
                "contents": [
                    {
                        "role": "model" if m.role == "assistant" else "user",
                        "parts": [{"text": content_to_plain_text(m.content)}],
                    }
                    for m in messages
                ]
            }
            if system:
                payload["systemInstruction"] = {"parts": [{"text": system}]}
            gen_cfg: dict[str, Any] = {}
            if request.temperature is not None:
                gen_cfg["temperature"] = request.temperature
            if request.max_tokens is not None:
                gen_cfg["maxOutputTokens"] = request.max_tokens
            if request.response_format is not None:
                if request.response_format.type == "json_object":
                    gen_cfg["responseMimeType"] = "application/json"
                elif request.response_format.type == "json_schema":
                    gen_cfg["responseMimeType"] = "application/json"
                    gen_cfg["responseSchema"] = dict(request.response_format.json_schema.schema)
            if gen_cfg:
                payload["generationConfig"] = gen_cfg
            if request.tools:
                payload["tools"] = [
                    {
                        "functionDeclarations": [
                            {
                                "name": t.name,
                                "description": t.description,
                                "parameters": dict(t.input_schema),
                            }
                            for t in request.tools
                        ]
                    }
                ]
            encoded_model = quote(request.model, safe="")
            url = f"{endpoint.base_url}/models/{encoded_model}:streamGenerateContent?alt=sse"
            return url, headers, json.dumps(payload)

        # OpenAI-compatible dialect
        if endpoint.api_key and "authorization" not in lower_keys:
            headers["authorization"] = f"Bearer {endpoint.api_key}"

        oai_messages: list[dict[str, Any]] = []
        if system:
            oai_messages.append({"role": "system", "content": system})
        for m in messages:
            entry: dict[str, Any] = {
                "role": m.role,
                "content": content_to_plain_text(m.content),
            }
            if m.name:
                entry["name"] = m.name
            if m.tool_call_id:
                entry["tool_call_id"] = m.tool_call_id
            oai_messages.append(entry)

        payload = {
            "model": request.model,
            "stream": True,
            "stream_options": {"include_usage": True},
            "messages": oai_messages,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        if request.reasoning_effort is not None and request.reasoning_effort != "none":
            payload["reasoning_effort"] = request.reasoning_effort
        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": dict(t.input_schema),
                        **({"strict": t.strict} if t.strict is not None else {}),
                    },
                }
                for t in request.tools
            ]
        if request.response_format is not None:
            if request.response_format.type == "json_object":
                payload["response_format"] = {"type": "json_object"}
            elif request.response_format.type == "json_schema":
                payload["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": request.response_format.json_schema.name,
                        "description": request.response_format.json_schema.description,
                        "schema": dict(request.response_format.json_schema.schema),
                        "strict": (
                            True
                            if request.response_format.json_schema.strict is None
                            else request.response_format.json_schema.strict
                        ),
                    },
                }
        url = (
            endpoint.base_url
            if endpoint.base_url.endswith("/chat/completions")
            else f"{endpoint.base_url}/chat/completions"
        )
        return url, headers, json.dumps(payload)

    async def stream(self, request: InferenceRequest) -> AsyncIterator[StreamEvent]:
        validate_inference_request(request)
        provider = str(request.provider)
        events = create_event_factory(provider, request.model, self._options.clock)
        cancellation = ManagedCancellation(request.cancel_event, request.timeout_ms)

        ttft_ms: int | None = None

        def record_first_token() -> None:
            nonlocal ttft_ms
            if ttft_ms is None:
                ttft_ms = events.elapsed()

        secrets_to_redact: list[str | None] = []
        owned_client: httpx.AsyncClient | None = None
        response: httpx.Response | None = None

        try:
            endpoint = self._resolve_endpoint(request)
            secrets_to_redact = [endpoint.api_key, *endpoint.headers.values()]

            # Hard P0 OAuth guard on resolved endpoint config (before building httpx request).
            assert_direct_http_allowed(
                provider=provider,
                model=request.model,
                auth_mode=str(request.auth_mode) if request.auth_mode is not None else None,
                credential_types=endpoint.credential_types,
                api_key=endpoint.api_key,
                base_url=endpoint.base_url,
                headers=endpoint.headers,
                unsafe_allow_oauth_direct_http=self._options.unsafe_allow_oauth_direct_http,
            )

            # Reject CR/LF header injection in API key and headers.
            if endpoint.api_key is not None and ("\r" in endpoint.api_key or "\n" in endpoint.api_key):
                raise GatewayClientError(
                    "invalid_request",
                    f'Invalid API key for provider "{provider}": header values must not contain CR or LF characters',
                    provider=provider,
                    model=request.model,
                )
            for header_name, header_value in endpoint.headers.items():
                if (
                    "\r" in header_name
                    or "\n" in header_name
                    or "\r" in header_value
                    or "\n" in header_value
                ):
                    clean_name = header_name.replace("\r", "").replace("\n", "")
                    raise GatewayClientError(
                        "invalid_request",
                        f'Invalid HTTP header "{clean_name}": must not contain CR or LF characters',
                        provider=provider,
                        model=request.model,
                    )

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            url, headers, body = self._build_request(request, endpoint)

            timeout_sec = (request.timeout_ms / 1000.0) if request.timeout_ms is not None else None
            if self._options.client is not None:
                http_client = self._options.client
            else:
                owned_client = httpx.AsyncClient(
                    transport=self._options.transport,
                    follow_redirects=False,
                    timeout=httpx.Timeout(timeout_sec) if timeout_sec is not None else None,
                )
                http_client = owned_client

            # Build the final httpx.Request first so client.headers, client.cookies,
            # client.params, and client.base_url are all materialized and inspected.
            built_request = http_client.build_request(
                "POST",
                url,
                headers=headers,
                content=body.encode("utf-8"),
            )

            extra_client_headers, extra_client_secrets = _inspect_client_auth_and_collect_headers(
                http_client,
                provider=provider,
                model=request.model,
                unsafe_allow_oauth_direct_http=self._options.unsafe_allow_oauth_direct_http,
            )
            secrets_to_redact.extend(extra_client_secrets)
            for hdr_name, hdr_val in built_request.headers.multi_items():
                if hdr_name.lower() not in _NON_SECRET_HEADER_NAMES:
                    secrets_to_redact.append(hdr_val)

            final_url_str = str(built_request.url)
            final_host, final_port = _parse_and_validate_base_url(
                final_url_str,
                provider=provider,
                model=request.model,
            )

            all_final_headers = [
                *built_request.headers.multi_items(),
                *extra_client_headers,
            ]
            assert_direct_http_allowed(
                provider=provider,
                model=request.model,
                auth_mode=str(request.auth_mode) if request.auth_mode is not None else None,
                credential_types=endpoint.credential_types,
                api_key=endpoint.api_key,
                base_url=final_url_str,
                headers=all_final_headers,
                unsafe_allow_oauth_direct_http=self._options.unsafe_allow_oauth_direct_http,
            )

            # Resolve hostnames via async DNS and block metadata/link-local IPs before connecting.
            await _validate_resolved_host_ips(
                final_host,
                final_port,
                cancellation=cancellation,
                provider=provider,
                model=request.model,
            )

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            effective_auth_mode: AuthMode = (
                "api_key"
                if request.auth_mode == "api_key"
                else "local"
                if request.auth_mode == "local"
                else "sdk"
                if request.auth_mode == "sdk"
                else "cli"
                if request.auth_mode == "cli"
                else ("local" if provider == "local" else "api_key")
            )

            yield events.start(
                auth_mode=effective_auth_mode,
                request_id=request.metadata.request_id if request.metadata else None,
            )

            response = await cancellation.await_or_abort(
                http_client.send(
                    built_request,
                    stream=True,
                    follow_redirects=False,
                ),
                on_late_result=lambda r: r.aclose(),
            )

            status = response.status_code
            if 300 <= status < 400:
                yield events.error(
                    GatewayClientError(
                        "upstream_error",
                        f"HTTP {status} redirect from {provider} rejected to prevent credential forwarding",
                        provider=provider,
                        model=request.model,
                        status_code=status,
                        retryable=False,
                    )
                )
                return

            if status >= 400:
                raw_body = await _read_bounded_response_text(
                    response,
                    self._options.max_error_body_bytes,
                    cancellation=cancellation,
                )
                # Redact BEFORE truncating to 500 chars so secrets straddling index 500 cannot leak.
                error_body = redact_secrets(raw_body, secrets_to_redact)[:500]
                safe_reason = redact_secrets(response.reason_phrase or "", secrets_to_redact)[:500]
                code = classify_http_status(status)
                yield events.error(
                    GatewayClientError(
                        code,
                        f"HTTP {status} from {provider}: {error_body or safe_reason}",
                        provider=provider,
                        model=request.model,
                        status_code=status,
                    )
                )
                return

            usage: UsageMetrics = empty_usage()
            finish_reason: FinishReason = "stop"
            pending_tools: dict[int, _PendingToolAccumulator] = {}

            async with contextlib.aclosing(
                parse_sse_stream(
                    response.aiter_bytes(),
                    cancellation=cancellation,
                    max_line_bytes=self._options.max_line_bytes,
                    max_event_bytes=self._options.max_event_bytes,
                )
            ) as sse_stream:
                async for sse in sse_stream:
                    if cancellation.is_aborted:
                        yield events.error(cancellation.to_error(provider, request.model))
                        return

                    data = sse.data.strip()
                    if not data or data == "[DONE]":
                        continue

                    try:
                        parsed = json.loads(data)
                    except Exception:
                        continue
                    if not isinstance(parsed, dict):
                        continue

                    if endpoint.dialect == "anthropic":
                        ev_type = sse.event or (
                            parsed.get("type") if isinstance(parsed.get("type"), str) else ""
                        )
                        raw_idx = parsed.get("index", 0)
                        index = raw_idx if isinstance(raw_idx, int) else 0

                        if ev_type == "message_start":
                            msg_obj = parsed.get("message")
                            u = msg_obj.get("usage") if isinstance(msg_obj, dict) else None
                            if isinstance(u, dict):
                                patch = UsagePatch(
                                    input_tokens=u.get("input_tokens")
                                    if isinstance(u.get("input_tokens"), int)
                                    else None,
                                    cache_read_tokens=u.get("cache_read_input_tokens")
                                    if isinstance(u.get("cache_read_input_tokens"), int)
                                    else None,
                                    cache_write_tokens=u.get("cache_creation_input_tokens")
                                    if isinstance(u.get("cache_creation_input_tokens"), int)
                                    else None,
                                )
                                usage = merge_usage(usage, patch)
                                yield events.usage(patch)
                        elif ev_type == "content_block_start":
                            block = parsed.get("content_block")
                            if isinstance(block, dict) and block.get("type") == "tool_use":
                                pending_tools[index] = _PendingToolAccumulator(
                                    id=str(block.get("id") or f"tool_{index}"),
                                    name=str(block.get("name") or "unknown"),
                                )
                        elif ev_type == "content_block_delta":
                            delta = parsed.get("delta")
                            if isinstance(delta, dict):
                                d_type = delta.get("type")
                                if d_type == "thinking_delta" and isinstance(
                                    delta.get("thinking"), str
                                ):
                                    record_first_token()
                                    yield events.thinking_delta(delta["thinking"], index)
                                elif d_type == "text_delta" and isinstance(delta.get("text"), str):
                                    record_first_token()
                                    yield events.text_delta(delta["text"], index)
                                elif d_type == "input_json_delta" and isinstance(
                                    delta.get("partial_json"), str
                                ):
                                    record_first_token()
                                    pending = pending_tools.get(index)
                                    if pending is not None:
                                        pending.append_delta(
                                            delta["partial_json"],
                                            max_bytes=self._options.max_tool_args_bytes,
                                            provider=provider,
                                            model=request.model,
                                        )
                                        yield events.tool_call_delta(
                                            index=index,
                                            id=pending.id,
                                            name=pending.name,
                                            arguments_delta=delta["partial_json"],
                                        )
                        elif ev_type == "content_block_stop":
                            pending = pending_tools.pop(index, None)
                            if pending is not None:
                                args_json = pending.build_json()
                                yield events.tool_call(
                                    ToolCall(
                                        id=pending.id,
                                        name=pending.name,
                                        arguments_json=args_json,
                                        arguments=safe_parse_json(args_json),
                                    ),
                                    index,
                                )
                        elif ev_type == "message_delta":
                            delta = parsed.get("delta")
                            if isinstance(delta, dict) and delta.get("stop_reason") is not None:
                                finish_reason = _map_anthropic_stop_reason(delta["stop_reason"])
                            u = parsed.get("usage")
                            if isinstance(u, dict) and isinstance(u.get("output_tokens"), int):
                                patch = UsagePatch(output_tokens=u["output_tokens"])
                                usage = merge_usage(usage, patch)
                                yield events.usage(patch)
                        elif ev_type == "error":
                            err_obj = parsed.get("error")
                            msg = (
                                err_obj.get("message")
                                if isinstance(err_obj, dict)
                                and isinstance(err_obj.get("message"), str)
                                else "Anthropic streaming error"
                            )
                            yield events.error(
                                normalize_error(
                                    RuntimeError(msg),
                                    provider=provider,
                                    model=request.model,
                                    secrets=secrets_to_redact,
                                )
                            )
                            return
                    elif endpoint.dialect == "gemini":
                        candidates = parsed.get("candidates")
                        if isinstance(candidates, list) and candidates:
                            cand = candidates[0]
                            if isinstance(cand, dict):
                                content = cand.get("content")
                                parts = content.get("parts") if isinstance(content, dict) else None
                                if isinstance(parts, list):
                                    for i, part in enumerate(parts):
                                        if not isinstance(part, dict):
                                            continue
                                        if part.get("thought") is True and isinstance(
                                            part.get("text"), str
                                        ):
                                            record_first_token()
                                            yield events.thinking_delta(part["text"], i)
                                        elif isinstance(part.get("text"), str):
                                            record_first_token()
                                            yield events.text_delta(part["text"], i)
                                        elif isinstance(part.get("functionCall"), dict):
                                            record_first_token()
                                            fc = part["functionCall"]
                                            args = fc.get("args", {})
                                            args_json = (
                                                args if isinstance(args, str) else json.dumps(args)
                                            )
                                            if (
                                                len(args_json.encode("utf-8"))
                                                > self._options.max_tool_args_bytes
                                            ):
                                                raise GatewayClientError(
                                                    "upstream_error",
                                                    f"Tool call arguments exceeded maximum allowed size ({self._options.max_tool_args_bytes} bytes)",
                                                    provider=provider,
                                                    model=request.model,
                                                )
                                            yield events.tool_call(
                                                ToolCall(
                                                    id=str(fc.get("id") or f"gemini_tool_{i}"),
                                                    name=str(fc.get("name") or "unknown"),
                                                    arguments_json=args_json,
                                                    arguments=safe_parse_json(args)
                                                    if isinstance(args, str)
                                                    else args,
                                                ),
                                                i,
                                            )
                                if isinstance(cand.get("finishReason"), str):
                                    finish_reason = _map_gemini_finish_reason(cand["finishReason"])
                        usage_meta = parsed.get("usageMetadata")
                        if isinstance(usage_meta, dict):
                            patch = UsagePatch(
                                input_tokens=usage_meta.get("promptTokenCount")
                                if isinstance(usage_meta.get("promptTokenCount"), int)
                                else None,
                                output_tokens=usage_meta.get("candidatesTokenCount")
                                if isinstance(usage_meta.get("candidatesTokenCount"), int)
                                else None,
                                reasoning_tokens=usage_meta.get("thoughtsTokenCount")
                                if isinstance(usage_meta.get("thoughtsTokenCount"), int)
                                else None,
                                cache_read_tokens=usage_meta.get("cachedContentTokenCount")
                                if isinstance(usage_meta.get("cachedContentTokenCount"), int)
                                else None,
                            )
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)
                    else:
                        # OpenAI-compatible SSE chunk
                        choices = parsed.get("choices")
                        if isinstance(choices, list) and choices:
                            choice = choices[0]
                            if isinstance(choice, dict):
                                delta = choice.get("delta")
                                if isinstance(delta, dict):
                                    reasoning = delta.get("reasoning_content")
                                    if not isinstance(reasoning, str):
                                        reasoning = delta.get("reasoning")
                                    if isinstance(reasoning, str) and reasoning:
                                        record_first_token()
                                        yield events.thinking_delta(reasoning)
                                    if isinstance(delta.get("content"), str) and delta["content"]:
                                        record_first_token()
                                        yield events.text_delta(delta["content"])
                                    tcs = delta.get("tool_calls")
                                    if isinstance(tcs, list):
                                        for raw_tc in tcs:
                                            if not isinstance(raw_tc, dict):
                                                continue
                                            idx = (
                                                raw_tc["index"]
                                                if isinstance(raw_tc.get("index"), int)
                                                else 0
                                            )
                                            existing = pending_tools.setdefault(
                                                idx,
                                                _PendingToolAccumulator(
                                                    id=str(raw_tc.get("id") or f"call_{idx}"),
                                                    name="",
                                                ),
                                            )
                                            if isinstance(raw_tc.get("id"), str):
                                                existing.id = raw_tc["id"]
                                            fn = raw_tc.get("function")
                                            if isinstance(fn, dict):
                                                if isinstance(fn.get("name"), str):
                                                    existing.name = fn["name"]
                                                arg_delta = (
                                                    fn["arguments"]
                                                    if isinstance(fn.get("arguments"), str)
                                                    else ""
                                                )
                                            else:
                                                arg_delta = ""
                                            existing.append_delta(
                                                arg_delta,
                                                max_bytes=self._options.max_tool_args_bytes,
                                                provider=provider,
                                                model=request.model,
                                            )
                                            record_first_token()
                                            yield events.tool_call_delta(
                                                index=idx,
                                                id=existing.id,
                                                name=existing.name or None,
                                                arguments_delta=arg_delta,
                                            )
                                if choice.get("finish_reason") is not None:
                                    finish_reason = _map_openai_finish_reason(
                                        choice["finish_reason"]
                                    )

                        raw_usage = parsed.get("usage")
                        if isinstance(raw_usage, dict):
                            prompt_details = raw_usage.get("prompt_tokens_details")
                            completion_details = raw_usage.get("completion_tokens_details")
                            patch = UsagePatch(
                                input_tokens=raw_usage.get("prompt_tokens")
                                if isinstance(raw_usage.get("prompt_tokens"), int)
                                else None,
                                output_tokens=raw_usage.get("completion_tokens")
                                if isinstance(raw_usage.get("completion_tokens"), int)
                                else None,
                                reasoning_tokens=(
                                    completion_details.get("reasoning_tokens")
                                    if isinstance(completion_details, dict)
                                    and isinstance(completion_details.get("reasoning_tokens"), int)
                                    else None
                                ),
                                cache_read_tokens=(
                                    prompt_details.get("cached_tokens")
                                    if isinstance(prompt_details, dict)
                                    and isinstance(prompt_details.get("cached_tokens"), int)
                                    else None
                                ),
                            )
                            usage = merge_usage(usage, patch)
                            yield events.usage(patch)

            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return

            for idx, pending in pending_tools.items():
                args_json = pending.build_json()
                yield events.tool_call(
                    ToolCall(
                        id=pending.id,
                        name=pending.name or "unknown",
                        arguments_json=args_json,
                        arguments=safe_parse_json(args_json),
                    ),
                    idx,
                )

            pricing = self._options.pricing.get(request.model) if self._options.pricing else None
            computed_cost = compute_cost_usd_micros(usage, pricing)
            if computed_cost != usage.cost_usd_micros:
                usage = merge_usage(usage, UsagePatch(cost_usd_micros=computed_cost))
                yield events.usage(UsagePatch(cost_usd_micros=computed_cost))

            yield events.done(
                finish_reason=finish_reason,
                usage=usage,
                timing=TimingMetrics(
                    started_at_ms=events.started_at_ms,
                    ttft_ms=ttft_ms,
                    duration_ms=events.elapsed(),
                ),
            )
        except asyncio.CancelledError:
            raise
        except AbortedOperationError:
            yield events.error(cancellation.to_error(provider, request.model))
        except httpx.TimeoutException as exc:
            yield events.error(
                GatewayClientError(
                    "timeout",
                    redact_secrets(str(exc) or "HTTP request timed out", secrets_to_redact),
                    provider=provider,
                    model=request.model,
                )
            )
        except Exception as exc:
            if cancellation.is_aborted:
                yield events.error(cancellation.to_error(provider, request.model))
                return
            yield events.error(
                normalize_error(
                    exc,
                    provider=provider,
                    model=request.model,
                    secrets=secrets_to_redact,
                )
            )
        finally:
            cancellation.cleanup()
            if response is not None:
                with contextlib.suppress(Exception):
                    await response.aclose()
            if owned_client is not None:
                with contextlib.suppress(Exception):
                    await owned_client.aclose()
