from __future__ import annotations

import base64
import json

import httpx
import pytest

from agent_gateway import (
    OAUTH_TOKEN_PREFIXES,
    GatewayClientError,
    HttpApiAdapter,
    HttpApiAdapterOptions,
    HttpProviderEndpointConfig,
    InferenceRequest,
    assert_direct_http_allowed,
    collect_inference_response,
    create_agent_gateway_client,
)


def _make_jwt(payload: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{header}.{body}.signature"


def _failing_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Network I/O must not happen when OAuth guard blocks: {request.url}")

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_rejects_auth_mode_oauth() -> None:
    client = create_agent_gateway_client(
        http=HttpApiAdapterOptions(
            providers={"openai": HttpProviderEndpointConfig(api_key="sk-proj-validkey12345")},
            transport=_failing_transport(),
        )
    )
    with pytest.raises(GatewayClientError) as exc_info:
        await client.generate(
            InferenceRequest(
                provider="openai",
                model="gpt-4o",
                prompt="hi",
                auth_mode="oauth",
            )
        )
    assert exc_info.value.code == "oauth_direct_http_forbidden"
    assert exc_info.value.retryable is False


@pytest.mark.asyncio
async def test_rejects_if_either_provider_or_request_credential_type_is_oauth() -> None:
    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(
                    api_key="sk-proj-validkey12345",
                    credential_type="oauth",
                ),
                "anthropic": HttpProviderEndpointConfig(
                    api_key="sk-ant-api03-validkey12345",
                    credential_type="api_key",
                ),
            },
            transport=_failing_transport(),
        )
    )

    # Provider config is oauth, per-request attempts to claim api_key -> MUST reject.
    req1 = InferenceRequest(
        provider="openai",
        model="gpt-4o",
        prompt="hi",
        adapter_options={"credential_type": "api_key"},
    )
    with pytest.raises(GatewayClientError) as exc1:
        await collect_inference_response(req1, adapter.stream(req1))
    assert exc1.value.code == "oauth_direct_http_forbidden"

    # Provider config is api_key, per-request is oauth2 -> MUST reject.
    req2 = InferenceRequest(
        provider="anthropic",
        model="claude-3-5-sonnet",
        prompt="hi",
        adapter_options={"credential_type": "oauth2"},
    )
    with pytest.raises(GatewayClientError) as exc2:
        await collect_inference_response(req2, adapter.stream(req2))
    assert exc2.value.code == "oauth_direct_http_forbidden"


@pytest.mark.parametrize(
    "oauth_token",
    [
        "ya29.a0AfH6SMC_example_google_oauth",
        "sk-ant-oat01-example-anthropic-oauth",
        "sk-ant-ort01-example-anthropic-refresh",
        "oauth_1234567890abcdef",
        "oauth2_1234567890abcdef",
        "gho_1234567890abcdef",
        "ghu_1234567890abcdef",
        "aisg_pool_oauth_token_1234567890",
        "Bearer aisg_pool_oauth_token_1234567890",
        _make_jwt({"sub": "user-1", "scope": "openid email"}),
        _make_jwt({"iss": "https://accounts.google.com", "sub": "user-1"}),
        _make_jwt({"iss": "https://auth.openai.com", "https://api.openai.com/auth": {}}),
    ],
)
def test_rejects_oauth_tokens_in_api_key_headers_and_urls(oauth_token: str) -> None:
    assert "aisg_" in OAUTH_TOKEN_PREFIXES

    with pytest.raises(GatewayClientError) as exc_key:
        assert_direct_http_allowed(provider="openai", api_key=oauth_token)
    assert exc_key.value.code == "oauth_direct_http_forbidden"

    with pytest.raises(GatewayClientError) as exc_cookie:
        assert_direct_http_allowed(
            provider="openai",
            headers={"Cookie": f"session={oauth_token}; theme=dark"},
        )
    assert exc_cookie.value.code == "oauth_direct_http_forbidden"

    with pytest.raises(GatewayClientError) as exc_proxy:
        assert_direct_http_allowed(
            provider="openai",
            headers={"Proxy-Authorization": f"Bearer {oauth_token}"},
        )
    assert exc_proxy.value.code == "oauth_direct_http_forbidden"

    with pytest.raises(GatewayClientError) as exc_query:
        assert_direct_http_allowed(
            provider="openai",
            base_url=f"https://api.openai.com/v1?token={oauth_token}",
        )
    assert exc_query.value.code == "oauth_direct_http_forbidden"

    with pytest.raises(GatewayClientError) as exc_hash:
        assert_direct_http_allowed(
            provider="openai",
            base_url=f"https://api.openai.com/v1#tok={oauth_token}",
        )
    assert exc_hash.value.code == "oauth_direct_http_forbidden"

    with pytest.raises(GatewayClientError) as exc_userinfo:
        assert_direct_http_allowed(
            provider="openai",
            base_url=f"https://user:{oauth_token}@api.openai.com/v1",
        )
    assert exc_userinfo.value.code == "oauth_direct_http_forbidden"


@pytest.mark.asyncio
async def test_aisg_token_regression_blocks_raw_http_calls_to_oauth_pool_apps() -> None:
    adapter = HttpApiAdapter(
        HttpApiAdapterOptions(
            providers={
                "openai": HttpProviderEndpointConfig(
                    base_url="https://gateway.example.com/v1",
                    api_key="aisg_0123456789abcdef_pool_token",
                )
            },
            transport=_failing_transport(),
        )
    )
    req = InferenceRequest(provider="openai", model="gpt-4o", prompt="hello")
    with pytest.raises(GatewayClientError) as exc_info:
        await collect_inference_response(req, adapter.stream(req))
    assert exc_info.value.code == "oauth_direct_http_forbidden"


def test_allows_paid_api_keys_and_explicit_unsafe_override() -> None:
    assert_direct_http_allowed(provider="openai", api_key="sk-proj-genuine-paid-key-1234")
    assert_direct_http_allowed(provider="anthropic", api_key="sk-ant-api03-genuine-paid-key-1234")
    assert_direct_http_allowed(provider="gemini", api_key="AIzaSyGenuinePaidApiKey123456789")

    # Explicit dangerous override bypasses OAuth guard.
    assert_direct_http_allowed(
        provider="openai",
        auth_mode="oauth",
        credential_type="oauth2",
        api_key="aisg_override_allowed",
        unsafe_allow_oauth_direct_http=True,
    )
