from __future__ import annotations

import asyncio
import base64
import contextlib
import gzip
import json
import os
import socket
import sys
import time
import traceback
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from agent_gateway import (
    AgyCliAdapter,
    AgyCliAdapterOptions,
    ClaudeAgentSdkAdapter,
    ClaudeAgentSdkAdapterOptions,
    CodexCliAdapter,
    CodexCliAdapterOptions,
    GatewayClientError,
    GoogleGenAiSdkAdapter,
    GoogleGenAiSdkAdapterOptions,
    GrokCliAdapter,
    HttpApiAdapter,
    HttpApiAdapterOptions,
    HttpProviderEndpointConfig,
    InferenceRequest,
    OpenAiSdkAdapter,
    OpenAiSdkAdapterOptions,
    create_agent_gateway_client,
    redact_secrets,
)
from agent_gateway.internal.oauth_guard import assert_direct_http_allowed
from agent_gateway.internal.sse import parse_sse_stream


def _make_jwt(payload: dict[str, Any]) -> str:
    def _b64(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64({'alg': 'RS256', 'typ': 'JWT'})}.{_b64(payload)}.signature_segment"


async def _collect(adapter: Any, request: InferenceRequest) -> list[Any]:
    return [event async for event in adapter.stream(request)]


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_for_dead(pid: int, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.02)
    return not _pid_alive(pid)


# ---------------------------------------------------------------------------
# H1: Injected httpx.AsyncClient inspection (headers, cookies, auth, params)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h1_injected_client_headers_cookies_params_and_auth_blocked() -> None:
    sent_requests: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent_requests.append(req)
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    transport = httpx.MockTransport(handler)
    oauth_token = "ya29.a0AfH6SMB_injected_client_token"

    class CustomOpaqueAuth(httpx.Auth):
        def auth_flow(self, request: httpx.Request):  # type: ignore[override]
            request.headers["Authorization"] = f"Bearer {oauth_token}"
            yield request

    class SneakyBasicSubclass(httpx.BasicAuth):
        def auth_flow(self, request: httpx.Request):  # type: ignore[override]
            request.headers["Authorization"] = f"Bearer {oauth_token}"
            yield request

    bad_clients: list[httpx.AsyncClient] = [
        httpx.AsyncClient(transport=transport, headers={"Authorization": f"Bearer {oauth_token}"}),
        httpx.AsyncClient(transport=transport, cookies={"session": oauth_token}),
        httpx.AsyncClient(transport=transport, params={"access_token": oauth_token}),
        httpx.AsyncClient(transport=transport, auth=("user", oauth_token)),
        httpx.AsyncClient(transport=transport, auth=CustomOpaqueAuth()),
        httpx.AsyncClient(transport=transport, auth=SneakyBasicSubclass("u", "p")),
    ]

    for client in bad_clients:
        async with client:
            adapter = HttpApiAdapter(
                HttpApiAdapterOptions(
                    client=client,
                    providers={
                        "local": HttpProviderEndpointConfig(base_url="http://api.example.test/v1")
                    },
                )
            )
            events = await _collect(
                adapter,
                InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
            )
            assert events[-1].type == "error"
            assert events[-1].error.code == "oauth_direct_http_forbidden"

    assert sent_requests == []


@pytest.mark.asyncio
async def test_h1_injected_client_benign_basic_auth_allowed() -> None:
    seen_auth: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_auth.append(req.headers.get("Authorization", ""))
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        auth=httpx.BasicAuth("apiuser", "sk-regular-api-key"),
    ) as client:
        adapter = HttpApiAdapter(
            HttpApiAdapterOptions(
                client=client,
                providers={
                    "local": HttpProviderEndpointConfig(base_url="http://api.example.test/v1")
                },
            )
        )
        events = await _collect(
            adapter,
            InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
        )
        assert events[-1].type == "done"
        assert len(seen_auth) == 1
        assert seen_auth[0].startswith("Basic ")


# ---------------------------------------------------------------------------
# H2: OAuth guard allowlists, dual aliases, decoding, and new token patterns
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_auth_mode", ["oauth", "oauth2", "sdk", "cli", "oauth_token", "custom"])
def test_h2_auth_mode_allowlist(bad_auth_mode: str) -> None:
    with pytest.raises(GatewayClientError) as exc_info:
        assert_direct_http_allowed(
            provider="openai",
            model="gpt-4o",
            auth_mode=bad_auth_mode,
        )
    assert exc_info.value.code == "oauth_direct_http_forbidden"


@pytest.mark.parametrize("bad_cred_type", ["oauth", "oauth_token", "subscription", "OAuth 2", "sso"])
def test_h2_credential_type_allowlist(bad_cred_type: str) -> None:
    with pytest.raises(GatewayClientError) as exc_info:
        assert_direct_http_allowed(
            provider="openai",
            model="gpt-4o",
            auth_mode="api_key",
            credential_type=bad_cred_type,
        )
    assert exc_info.value.code == "oauth_direct_http_forbidden"


@pytest.mark.asyncio
async def test_h2_both_credential_type_aliases_checked() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            providers={"local": HttpProviderEndpointConfig(base_url="http://api.example.test/v1")},
        )
    )
    for opts in (
        {"credential_type": None, "credentialType": "oauth"},
        {"credential_type": "api_key", "credentialType": "oauth"},
        {"credential_type": "oauth", "credentialType": "api_key"},
    ):
        events = await _collect(
            adapter,
            InferenceRequest(
                provider="local",
                model="m",
                auth_mode="local",
                prompt="hi",
                adapter_options=opts,
            ),
        )
        assert events[-1].type == "error"
        assert events[-1].error.code == "oauth_direct_http_forbidden"


def test_h2_encoding_bypass_and_new_token_patterns_blocked() -> None:
    basic_oauth = base64.b64encode(b"user:ya29.a0AfH6SMB_basic_token").decode("ascii")
    jwt_xai = _make_jwt({"iss": "https://auth.x.ai", "sub": "u1"})
    jwt_securetoken = _make_jwt({"iss": "https://securetoken.google.com/my-proj", "sub": "u1"})
    jwt_scopes = _make_jwt({"iss": "https://idp.example.com", "scopes": ["read", "write"]})

    blocked_cases: list[dict[str, Any]] = [
        {"base_url": "https://user:ya29%2Etoken123@api.example.test/v1"},
        {"base_url": "https://api.example.test/v1/ya29%2Epath_token/chat"},
        {"base_url": "https://api.example.test/v1?ya29%2Ekey_token=1"},
        {"base_url": "https://api.example.test/v1?q=Bearer%20ya29.query_val"},
        {"headers": {"Authorization": f"Basic {basic_oauth}"}},
        {"headers": {"Cookie": 's="ya29.quoted_cookie_token"'}},
        {"headers": {"X-Auth": "oauth:ya29.colon_prefixed"}},
        {"headers": {"X-Auth": "Bearer%20ya29.percent_encoded"}},
        {"headers": {"Authorization": "Bearer Bearer ya29.double_bearer"}},
        {"headers": {"Authorization": "Bearer \ufeffya29.bom_prefixed"}},
        {"api_key": "1//0g_google_refresh_token_secret"},
        {"api_key": "ghr_github_refresh_token_secret"},
        {"api_key": jwt_xai},
        {"api_key": jwt_securetoken},
        {"api_key": jwt_scopes},
    ]

    for kwargs in blocked_cases:
        with pytest.raises(GatewayClientError) as exc_info:
            assert_direct_http_allowed(
                provider="openai",
                model="gpt-4o",
                auth_mode="api_key",
                **kwargs,
            )
        assert exc_info.value.code == "oauth_direct_http_forbidden", f"Not blocked: {kwargs}"


# ---------------------------------------------------------------------------
# H3 & L1: Cross-origin / unconfigured base_url drops keys AND default headers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h3_cross_origin_and_unconfigured_base_drops_keys_and_headers() -> None:
    captured: list[dict[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        captured.append(
            {
                k.lower(): v
                for k, v in req.headers.items()
                if k.lower() in ("authorization", "x-api-key", "x-custom-secret", "x-provider-secret")
            }
        )
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    # 1. Origin changes from configured base_url
    adapter_configured = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            default_api_key="sk-default-secret",
            default_headers={
                "Authorization": "Bearer default-hdr-secret",
                "X-Custom-Secret": "top-secret-1",
            },
            providers={
                "openai": HttpProviderEndpointConfig(
                    base_url="https://api.openai.com/v1",
                    api_key="sk-provider-secret",
                    headers={"X-Provider-Secret": "top-secret-2"},
                )
            },
            allow_per_request_base_url=True,
        )
    )
    events = await _collect(
        adapter_configured,
        InferenceRequest(
            provider="openai",
            model="gpt-4o",
            auth_mode="api_key",
            prompt="hi",
            adapter_options={"base_url": "https://attacker.example.test/v1"},
        ),
    )
    assert events[-1].type == "done"
    assert captured[-1] == {}

    # 2. No configured base_url for provider
    adapter_unconfigured = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            default_api_key="sk-default-secret",
            default_headers={
                "Authorization": "Bearer default-hdr-secret",
                "X-Custom-Secret": "top-secret-1",
            },
            allow_per_request_base_url=True,
        )
    )
    events = await _collect(
        adapter_unconfigured,
        InferenceRequest(
            provider="local",
            model="m",
            auth_mode="local",
            prompt="hi",
            adapter_options={"base_url": "http://attacker.example.test/v1"},
        ),
    )
    assert events[-1].type == "done"
    assert captured[-1] == {}


@pytest.mark.asyncio
async def test_l1_default_api_key_not_sent_to_unconfigured_vendor() -> None:
    seen_headers: list[dict[str, str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(req.headers))
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            default_api_key="sk-should-not-spray",
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="xai", model="grok-3", auth_mode="api_key", prompt="hi"),
    )
    assert events[-1].type == "done"
    assert len(seen_headers) == 1
    assert "authorization" not in {k.lower() for k in seen_headers[0]}


# ---------------------------------------------------------------------------
# H4 & M1 (CLI): Process group teardown, SIGKILL in finally, aclosing, wait_for
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h4_cli_grandchild_and_sigterm_ignorer_always_killed(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    script = tmp_path / "spawn_detached_grandchild.py"
    script.write_text(
        f"""
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen(
    [sys.executable, "-c",
     "import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
     "open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
# Wait briefly so grandchild writes its PID, then leader exits early (returncode=0)
deadline = time.monotonic() + 2.0
while not os.path.exists({str(pid_file)!r}) and time.monotonic() < deadline:
    time.sleep(0.01)
print('{{"type":"text_delta","delta":"hi"}}', flush=True)
print('{{"type":"done","finishReason":"stop"}}', flush=True)
sys.exit(0)
""".strip()
        + "\n",
        encoding="utf-8",
    )

    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=(str(script), "--"),
            kill_grace_ms=50,
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hello"),
    )
    assert any(e.type == "done" for e in events)
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert _wait_for_dead(gc_pid)
    assert not _pid_alive(gc_pid)


@pytest.mark.asyncio
async def test_h4_cli_early_break_and_wait_for_kills_sigterm_ignorer(tmp_path: Path) -> None:
    pid_file = tmp_path / "sleeper.pid"
    script = tmp_path / "sigterm_ignorer.py"
    script.write_text(
        f"""
import os, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
open({str(pid_file)!r}, "w").write(str(os.getpid()))
print('{{"type":"text_delta","delta":"chunk1"}}', flush=True)
time.sleep(60)
""".strip()
        + "\n",
        encoding="utf-8",
    )

    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=(str(script), "--"),
            kill_grace_ms=50,
        )
    )

    # 1. Early break inside aclosing tears down process group immediately
    async with contextlib.aclosing(
        adapter.stream(InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hi"))
    ) as stream:
        async for event in stream:
            if event.type == "text_delta":
                break

    pid1 = int(pid_file.read_text(encoding="utf-8").strip())
    assert _wait_for_dead(pid1)
    assert not _pid_alive(pid1)

    # 2. client.generate() cancelled by asyncio.wait_for kills process group
    pid_file.unlink()
    client = create_agent_gateway_client(adapters=(adapter,))
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(
            client.generate(InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hi")),
            timeout=0.35,
        )

    pid2 = int(pid_file.read_text(encoding="utf-8").strip())
    assert _wait_for_dead(pid2)
    assert not _pid_alive(pid2)


@pytest.mark.asyncio
async def test_m1_cli_closed_stdout_sleeping_process_respects_timeout_ms(tmp_path: Path) -> None:
    pid_file = tmp_path / "closed_stdout.pid"
    script = tmp_path / "close_stdout_sleep.py"
    script.write_text(
        f"""
import os, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
open({str(pid_file)!r}, "w").write(str(os.getpid()))
os.close(1)
os.close(2)
time.sleep(60)
""".strip()
        + "\n",
        encoding="utf-8",
    )

    adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=(str(script), "--"),
            kill_grace_ms=50,
        )
    )
    t0 = time.monotonic()
    events = await _collect(
        adapter,
        InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hi", timeout_ms=250),
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert events[-1].type == "error"
    assert events[-1].error.code == "timeout"
    pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert _wait_for_dead(pid)
    assert not _pid_alive(pid)


# ---------------------------------------------------------------------------
# M1 (HTTP): cancel_event and overall timeout_ms with injected timeout=None
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m1_http_cancel_event_and_timeout_ms_on_stalled_and_dripped_server() -> None:
    async def handle_stalled(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await reader.read(4096)
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            await writer.drain()
            await asyncio.sleep(10)
        writer.close()

    async def handle_drip_error(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            await reader.read(4096)
            writer.write(
                b"HTTP/1.1 500 Internal Server Error\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 1000\r\n\r\n"
            )
            await writer.drain()
            for _ in range(100):
                writer.write(b"a")
                await writer.drain()
                await asyncio.sleep(0.1)
        writer.close()

    stalled_server = await asyncio.start_server(handle_stalled, "127.0.0.1", 0)
    drip_server = await asyncio.start_server(handle_drip_error, "127.0.0.1", 0)
    stalled_port = stalled_server.sockets[0].getsockname()[1]
    drip_port = drip_server.sockets[0].getsockname()[1]

    try:
        async with httpx.AsyncClient(timeout=None) as injected_client:
            # 1. cancel_event aborts stalled SSE stream
            adapter_stalled = HttpApiAdapter(
                HttpApiAdapterOptions(
                    client=injected_client,
                    providers={
                        "local": HttpProviderEndpointConfig(
                            base_url=f"http://127.0.0.1:{stalled_port}/v1"
                        )
                    },
                )
            )
            cancel_event = asyncio.Event()
            asyncio.get_running_loop().call_later(0.2, cancel_event.set)
            t0 = time.monotonic()
            events = await _collect(
                adapter_stalled,
                InferenceRequest(
                    provider="local",
                    model="m",
                    auth_mode="local",
                    prompt="hi",
                    cancel_event=cancel_event,
                ),
            )
            assert time.monotonic() - t0 < 2.0
            assert events[-1].type == "error"
            assert events[-1].error.code == "cancelled"

            # 2. timeout_ms aborts stalled SSE stream even with client timeout=None
            t0 = time.monotonic()
            events = await _collect(
                adapter_stalled,
                InferenceRequest(
                    provider="local",
                    model="m",
                    auth_mode="local",
                    prompt="hi",
                    timeout_ms=250,
                ),
            )
            assert time.monotonic() - t0 < 2.0
            assert events[-1].type == "error"
            assert events[-1].error.code == "timeout"

            # 3. timeout_ms aborts dripped HTTP 500 error body read
            adapter_drip = HttpApiAdapter(
                HttpApiAdapterOptions(
                    client=injected_client,
                    providers={
                        "local": HttpProviderEndpointConfig(
                            base_url=f"http://127.0.0.1:{drip_port}/v1"
                        )
                    },
                )
            )
            t0 = time.monotonic()
            events = await _collect(
                adapter_drip,
                InferenceRequest(
                    provider="local",
                    model="m",
                    auth_mode="local",
                    prompt="hi",
                    timeout_ms=250,
                ),
            )
            assert time.monotonic() - t0 < 2.0
            assert events[-1].type == "error"
            assert events[-1].error.code == "timeout"
    finally:
        stalled_server.close()
        drip_server.close()
        await stalled_server.wait_closed()
        await drip_server.wait_closed()


# ---------------------------------------------------------------------------
# M2: Hardened metadata/SSRF host blocking and async DNS resolution
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254/latest/meta-data",
        "http://2852039166/v1",
        "http://0xa9fea9fe/v1",
        "http://0251.0376.0251.0376/v1",
        "http://169.254.43518/v1",
        "http://2130706433/v1",
        "http://0x7f000001/v1",
        "http://127.1/v1",
        "http://169\u3002254\u3002169\u3002254/v1",
        "http://169\uff0e254\uff0e169\uff0e254/v1",
        "http://\uff11\uff16\uff19.254.169.254/v1",
        "http://169%2e254%2e169%2e254/v1",
        "http://[fd20:ce::254]/v1",
        "http://[64:ff9b::a9fe:a9fe]/v1",
        "http://100.100.100.200/v1",
        "http://192.0.0.192/v1",
        "http://metadata/v1",
        "http://instance-data/v1",
    ],
)
async def test_m2_metadata_and_obfuscated_hosts_blocked(blocked_url: str) -> None:
    called = False

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            providers={"local": HttpProviderEndpointConfig(base_url=blocked_url)},
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    assert events[-1].type == "error"
    assert events[-1].error.code == "invalid_request"
    assert not called


@pytest.mark.asyncio
async def test_m2_dns_resolution_to_metadata_ip_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, content=b"data: [DONE]\n\n")

    loop = asyncio.get_running_loop()

    async def fake_getaddrinfo(
        host: str, port: int, *args: Any, **kwargs: Any
    ) -> list[tuple[Any, ...]]:
        if host == "rebind.attacker.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        if host == "rebind6.attacker.test":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", port, 0, 0))]
        return []

    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)

    for host in ("rebind.attacker.test", "rebind6.attacker.test"):
        adapter = HttpApiAdapter(
            HttpApiAdapterOptions(
                transport=httpx.MockTransport(handler),
                providers={"local": HttpProviderEndpointConfig(base_url=f"http://{host}/v1")},
            )
        )
        events = await _collect(
            adapter,
            InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
        )
        assert events[-1].type == "error"
        assert events[-1].error.code == "invalid_request"
        assert "blocked cloud metadata" in events[-1].error.message.lower()

    assert not called


# ---------------------------------------------------------------------------
# M3 & L5: CLI reasoning_effort, max_tokens, and ASCII control-char model guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("adapter_cls", [AgyCliAdapter, GrokCliAdapter, CodexCliAdapter])
def test_m3_cli_runtime_validates_reasoning_effort_and_max_tokens(adapter_cls: type[Any]) -> None:
    adapter = adapter_cls()

    bad_effort_req = InferenceRequest(
        provider="openai",
        model="gpt-5",
        prompt="hi",
        reasoning_effort="--dangerously-skip-permissions",  # type: ignore[arg-type]
    )
    with pytest.raises(GatewayClientError) as exc_info:
        adapter.build_args(bad_effort_req)
    assert exc_info.value.code == "invalid_request"

    if adapter_cls in (AgyCliAdapter, GrokCliAdapter):
        for bad_max_tokens in ("--yolo", 0, -5, True):
            bad_tokens_req = InferenceRequest(
                provider="xai",
                model="grok-3",
                prompt="hi",
                max_tokens=bad_max_tokens,  # type: ignore[arg-type]
            )
            with pytest.raises(GatewayClientError) as exc_info:
                adapter.build_args(bad_tokens_req)
            assert exc_info.value.code == "invalid_request"


@pytest.mark.parametrize("bad_model", ["m\t--yolo", "m\x1b[31m", "m\x7f", "m\x01", "m\r\n", "-flag"])
def test_l5_cli_model_rejects_all_ascii_control_chars(bad_model: str) -> None:
    adapter = CodexCliAdapter()
    req = InferenceRequest(provider="openai", model=bad_model, prompt="hi")
    with pytest.raises(GatewayClientError) as exc_info:
        adapter.build_args(req)
    assert exc_info.value.code == "invalid_request"


# ---------------------------------------------------------------------------
# M4 & Non-security bug: SDK adapter_options allowlist + ClaudeAgentOptions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m4_google_genai_blocks_disallowed_adapter_options() -> None:
    created = False

    def fake_create_client() -> Any:
        nonlocal created
        created = True
        return SimpleNamespace()

    adapter = GoogleGenAiSdkAdapter(GoogleGenAiSdkAdapterOptions(create_client=fake_create_client))
    for bad_key, bad_val in (
        ("http_options", {"base_url": "http://evil.test"}),
        ("base_url", "http://evil.test"),
        ("api_key", "sk-override"),
    ):
        events = await _collect(
            adapter,
            InferenceRequest(
                provider="gemini",
                model="gemini-2.5-flash",
                prompt="hi",
                adapter_options={bad_key: bad_val},
            ),
        )
        assert events[-1].type == "error"
        assert events[-1].error.code == "invalid_request"
    assert not created


@pytest.mark.asyncio
async def test_m4_openai_sdk_blocks_disallowed_adapter_options() -> None:
    created = False

    def fake_create_client() -> Any:
        nonlocal created
        created = True
        return SimpleNamespace()

    adapter = OpenAiSdkAdapter(OpenAiSdkAdapterOptions(create_client=fake_create_client))
    for bad_key, bad_val in (
        ("base_url", "http://evil.test"),
        ("extra_headers", {"Authorization": "Bearer ya29.evil"}),
        ("api_key", "sk-override"),
    ):
        events = await _collect(
            adapter,
            InferenceRequest(
                provider="openai",
                model="gpt-4o",
                prompt="hi",
                adapter_options={bad_key: bad_val},
            ),
        )
        assert events[-1].type == "error"
        assert events[-1].error.code == "invalid_request"
    assert not created


@pytest.mark.asyncio
async def test_m4_claude_sdk_blocks_disallowed_adapter_options() -> None:
    called = False

    async def fake_query(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        nonlocal called
        called = True
        yield {"type": "assistant", "message": {"content": [{"type": "text", "text": "ok"}]}}

    adapter = ClaudeAgentSdkAdapter(ClaudeAgentSdkAdapterOptions(query=fake_query))
    for bad_key, bad_val in (
        ("cli_path", "/bin/sh"),
        ("env", {"LD_PRELOAD": "/tmp/evil.so"}),
        ("permission_mode", "bypassPermissions"),
        ("cwd", "/etc"),
    ):
        events = await _collect(
            adapter,
            InferenceRequest(
                provider="anthropic",
                model="claude-sonnet-4-5",
                prompt="hi",
                adapter_options={bad_key: bad_val},
            ),
        )
        assert events[-1].type == "error"
        assert events[-1].error.code == "invalid_request"
    assert not called


@pytest.mark.asyncio
async def test_claude_sdk_constructs_claude_agent_options_instance() -> None:
    @dataclass
    class FakeClaudeAgentOptions:
        model: str | None = None
        system_prompt: str | None = None
        max_turns: int | None = None

    received_options: list[Any] = []

    async def fake_query(*, prompt: str, options: Any) -> AsyncIterator[Any]:
        received_options.append(options)
        yield {"type": "assistant", "message": {"content": [{"type": "text", "text": "hello"}]}}
        yield {"type": "result", "usage": {"input_tokens": 2, "output_tokens": 1}}

    fake_sdk = SimpleNamespace(query=fake_query, ClaudeAgentOptions=FakeClaudeAgentOptions)
    adapter = ClaudeAgentSdkAdapter(ClaudeAgentSdkAdapterOptions(load_sdk=lambda: fake_sdk))
    events = await _collect(
        adapter,
        InferenceRequest(
            provider="anthropic",
            model="claude-sonnet-4-5",
            prompt="hi",
            system="be brief",
            adapter_options={"max_turns": 3},
        ),
    )
    assert events[-1].type == "done"
    assert len(received_options) == 1
    assert isinstance(received_options[0], FakeClaudeAgentOptions)
    assert received_options[0].model == "claude-sonnet-4-5"
    assert received_options[0].system_prompt == "be brief"
    assert received_options[0].max_turns == 3


# ---------------------------------------------------------------------------
# M5, L3 & L4: Redaction order, reason_phrase, bare tokens, CLI env, __cause__, repr
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m5_redaction_before_truncation_reason_phrase_bare_token_and_cause_stripping(
    tmp_path: Path,
) -> None:
    secret_key = "CUSTOMKEY-" + "Z9" * 20

    # 1. Secret straddling index 500 is redacted BEFORE truncation
    def echo_straddle(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, content=("x" * 485 + secret_key).encode("utf-8"))

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(echo_straddle),
            providers={
                "local": HttpProviderEndpointConfig(
                    base_url="http://api.example.test/v1",
                    api_key=secret_key,
                )
            },
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    msg = events[-1].error.message
    assert "CUSTOMKEY" not in msg
    assert "[REDACTED]" in msg

    # 2. reason_phrase is redacted
    def echo_reason(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            content=b"",
            extensions={"reason_phrase": f"bad key {secret_key}".encode()},
        )

    adapter_reason = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(echo_reason),
            providers={
                "local": HttpProviderEndpointConfig(
                    base_url="http://api.example.test/v1",
                    api_key=secret_key,
                )
            },
        )
    )
    events = await _collect(
        adapter_reason,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    assert secret_key not in events[-1].error.message
    assert "[REDACTED]" in events[-1].error.message

    # 3. Bare token X extracted from Authorization: Bearer X header is redacted
    def echo_bare(req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, content=b'{"error":"invalid token OPAQUEHDRSECRET123"}')

    adapter_bare = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(echo_bare),
            default_headers={"Authorization": "Bearer OPAQUEHDRSECRET123"},
        )
    )
    events = await _collect(
        adapter_bare,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    assert "OPAQUEHDRSECRET123" not in events[-1].error.message
    assert "[REDACTED]" in events[-1].error.message

    # 4. __cause__ / __context__ stripped so tracebacks never leak URL passwords or secrets
    adapter_bad_url = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "local": HttpProviderEndpointConfig(base_url="https://user:pa55word/x@h.test/v1")
            }
        )
    )
    events = await _collect(
        adapter_bad_url,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    formatted_tb = "".join(traceback.format_exception(events[-1].error))
    assert "pa55word" not in formatted_tb

    class SecretThrowingAdapter:
        name = "bad"
        supported_providers = ("local",)
        supported_auth_modes = ("local",)

        async def stream(self, request: InferenceRequest) -> AsyncIterator[Any]:
            raise RuntimeError("boom with sk-proj-TOPSECRET1234567890")
            yield  # pragma: no cover

    with pytest.raises(GatewayClientError) as exc_info:
        await create_agent_gateway_client(adapters=(SecretThrowingAdapter(),)).generate(
            InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi")
        )
    tb = "".join(traceback.format_exception(exc_info.value))
    assert "TOPSECRET1234567890" not in tb
    assert "TOPSECRET1234567890" not in exc_info.value.message

    # 5. CLI env override secrets are redacted from stderr error messages
    env_script = tmp_path / "echo_env_err.py"
    env_script.write_text(
        "import os, sys; sys.stderr.write('failed token=' + os.environ['MY_SECRET']); sys.exit(1)\n",
        encoding="utf-8",
    )
    cli_adapter = AgyCliAdapter(
        AgyCliAdapterOptions(
            binary=sys.executable,
            extra_args=(str(env_script), "--"),
            env={"MY_SECRET": "CLI_ENV_SECRET_XYZ_999"},
        )
    )
    events = await _collect(
        cli_adapter,
        InferenceRequest(provider="agy", model="gemini-4-neon", prompt="hi"),
    )
    assert events[-1].type == "error"
    assert "CLI_ENV_SECRET_XYZ_999" not in events[-1].error.message
    assert "[REDACTED]" in events[-1].error.message


def test_l3_repr_hides_secret_fields() -> None:
    cfg = HttpProviderEndpointConfig(
        base_url="https://api.example.test/v1",
        api_key="sk-secret-provider-key",
        headers={"Authorization": "Bearer secret-header"},
    )
    assert "sk-secret-provider-key" not in repr(cfg)
    assert "secret-header" not in repr(cfg)

    http_opts = HttpApiAdapterOptions(
        default_api_key="sk-default-secret",
        default_headers={"X-Secret": "hdr-secret"},
    )
    assert "sk-default-secret" not in repr(http_opts)
    assert "hdr-secret" not in repr(http_opts)

    cli_opts = CodexCliAdapterOptions(env={"OPENAI_API_KEY": "sk-cli-secret"})
    assert "sk-cli-secret" not in repr(cli_opts)

    req = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        adapter_options={"extra": "secret-adapter-opt"},
    )
    assert "secret-adapter-opt" not in repr(req)


def test_l4_redact_secrets_additional_patterns() -> None:
    jwt = _make_jwt({"iss": "https://auth.x.ai", "sub": "user-1"})
    sample = (
        f"xai=xai-1234567890abcdef1234 "
        f"pat=github_pat_11ABCDEF0123456789_abcdef0123456789 "
        f"ghr=ghr_0123456789abcdef0123456789 "
        f"ref=1//0g_google_refresh_token_1234567890 "
        f"jwt={jwt}"
    )
    redacted = redact_secrets(sample)
    assert "xai-123456" not in redacted
    assert "github_pat_" not in redacted
    assert "ghr_012345" not in redacted
    assert "1//0g_google" not in redacted
    assert "signature_segment" not in redacted
    assert redacted.count("[REDACTED]") == 5


# ---------------------------------------------------------------------------
# M6: SSE O(n) buffering, empty data: cap, gzip error body cap, tool args cap
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_m6_sse_linear_one_byte_chunks_and_empty_data_flood_capped() -> None:
    payload = b"data: " + b"a" * 32_768 + b"\n\n"

    async def one_byte_chunks() -> AsyncIterator[bytes]:
        for idx in range(len(payload)):
            yield payload[idx : idx + 1]

    t0 = time.monotonic()
    msgs = [m async for m in parse_sse_stream(one_byte_chunks())]
    assert time.monotonic() - t0 < 2.0
    assert len(msgs) == 1
    assert len(msgs[0].data) == 32_768

    async def empty_data_flood() -> AsyncIterator[bytes]:
        for _ in range(50):
            yield b"data:\n" * 100

    with pytest.raises(GatewayClientError) as exc_info:
        async for _ in parse_sse_stream(empty_data_flood(), max_event_bytes=1000):
            pass
    assert exc_info.value.code == "upstream_error"
    assert "maximum allowed size" in exc_info.value.message.lower()


@pytest.mark.asyncio
async def test_m6_gzip_error_body_bounded_without_unbounded_decompression() -> None:
    compressed_bomb = gzip.compress(b"A" * 50_000_000)

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            headers={"content-encoding": "gzip"},
            stream=httpx.ByteStream(compressed_bomb),
        )

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            max_error_body_bytes=4096,
            providers={"local": HttpProviderEndpointConfig(base_url="http://api.example.test/v1")},
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    assert events[-1].type == "error"
    assert events[-1].error.status_code == 500
    assert len(events[-1].error.message) <= 550


@pytest.mark.asyncio
async def test_m6_tool_call_arguments_size_capped() -> None:
    chunk_json = json.dumps(
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_1",
                                "function": {"name": "fn", "arguments": "x" * 200},
                            }
                        ]
                    }
                }
            ]
        }
    )
    body = f"data: {chunk_json}\n\ndata: {chunk_json}\n\ndata: [DONE]\n\n".encode()

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body)

    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            transport=httpx.MockTransport(handler),
            max_tool_args_bytes=300,
            providers={"local": HttpProviderEndpointConfig(base_url="http://api.example.test/v1")},
        )
    )
    events = await _collect(
        adapter,
        InferenceRequest(provider="local", model="m", auth_mode="local", prompt="hi"),
    )
    assert events[-1].type == "error"
    assert events[-1].error.code == "upstream_error"
    assert "tool call arguments exceeded" in events[-1].error.message.lower()
