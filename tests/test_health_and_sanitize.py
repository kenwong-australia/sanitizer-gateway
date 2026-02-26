"""Health (no auth, upstream mocked) and sanitize 422/502."""
import os
import time
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.security import compute_signature

os.environ["GATEWAY_HMAC_SECRET"] = "test-secret"


def _headers(raw_body: bytes) -> dict[str, str]:
    ts = int(time.time())
    sig = compute_signature("test-secret", ts, raw_body)
    return {
        "x-praxio-timestamp": str(ts),
        "x-praxio-signature": sig,
        "content-type": "application/json",
    }


@pytest.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac


@pytest.mark.asyncio
async def test_health_no_auth(client):
    """GET /health requires no auth and returns ok, version, upstream_ok."""
    with patch("app.main.check_health", new_callable=AsyncMock) as m:
        m.return_value = True
        r = await client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True
    assert "version" in data
    assert data["upstream_ok"] is True


@pytest.mark.asyncio
async def test_health_upstream_down(client):
    """GET /health reports upstream_ok false when upstream fails."""
    with patch("app.main.check_health", new_callable=AsyncMock) as m:
        m.return_value = False
        r = await client.get("/health")
    assert r.status_code == 200
    assert r.json()["upstream_ok"] is False


@pytest.mark.asyncio
async def test_sanitize_415_wrong_content_type(client):
    """POST /sanitize with non-JSON Content-Type -> 415."""
    body = b'{"text":"hi"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers={
                "x-praxio-timestamp": str(int(time.time())),
                "x-praxio-signature": compute_signature("test-secret", int(time.time()), body),
                "content-type": "text/plain",
            },
        )
    assert r.status_code == 415


@pytest.mark.asyncio
async def test_sanitize_422_no_text(client):
    """POST /sanitize without "text" key -> 422."""
    body = b'{"other":"key"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post("/sanitize", content=body, headers=_headers(body))
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_sanitize_422_text_not_string(client):
    """POST /sanitize with text as number -> 422."""
    body = b'{"text":123}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post("/sanitize", content=body, headers=_headers(body))
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_sanitize_502_upstream_error(client):
    """Upstream returns non-200 -> gateway returns 502."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (500, {"error": "internal"}, 10.0)
        r = await client.post("/sanitize", content=body, headers=_headers(body))
    assert r.status_code == 502
    assert r.json() == {"detail": "upstream_error"}


@pytest.mark.asyncio
async def test_sanitize_502_upstream_timeout(client):
    """Upstream timeout -> gateway returns 502."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (0, None, 3000.0)
        r = await client.post("/sanitize", content=body, headers=_headers(body))
    assert r.status_code == 502
    assert r.json() == {"detail": "upstream_error"}


@pytest.mark.asyncio
async def test_sanitize_200_adds_gateway_request_id(client):
    """Successful sanitize response includes gateway_request_id."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (200, {"sanitized": "hello", "other": "value"}, 5.0)
        r = await client.post("/sanitize", content=body, headers=_headers(body))
    assert r.status_code == 200
    data = r.json()
    assert "gateway_request_id" in data
    assert data["sanitized"] == "hello"
    assert data["other"] == "value"
