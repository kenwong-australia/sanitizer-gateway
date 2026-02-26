"""Signature verification and timestamp replay."""
import time
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.security import compute_signature

# Ensure test secret
import os
os.environ["GATEWAY_HMAC_SECRET"] = "test-secret"


def _headers(secret: str, raw_body: bytes, timestamp: int | None = None) -> dict[str, str]:
    ts = timestamp if timestamp is not None else int(time.time())
    sig = compute_signature(secret, ts, raw_body)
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
async def test_signature_success(client):
    """Valid signature and timestamp -> 200 or 502 (upstream mocked)."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (200, {"sanitized": "hello"}, 10.0)
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers("test-secret", body),
        )
    assert r.status_code == 200
    data = r.json()
    assert "gateway_request_id" in data
    assert data.get("sanitized") == "hello"


@pytest.mark.asyncio
async def test_signature_fail_wrong_secret(client):
    """Signature computed with wrong secret -> 401."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers("wrong-secret", body),
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}


@pytest.mark.asyncio
async def test_signature_fail_tampered_body(client):
    """Signature for one body, send another -> 401."""
    body_signed = b'{"text":"hello"}'
    body_sent = b'{"text":"tampered"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body_sent,
            headers=_headers("test-secret", body_signed),
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}


@pytest.mark.asyncio
async def test_missing_headers_401(client):
    """Missing X-Praxio-Timestamp or X-Praxio-Signature -> 401."""
    body = b'{"text":"hello"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers={"content-type": "application/json"},
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}


@pytest.mark.asyncio
async def test_timestamp_replay_expired(client):
    """Timestamp too old (> 60s) -> 401."""
    body = b'{"text":"hello"}'
    old_ts = int(time.time()) - 61
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers("test-secret", body, timestamp=old_ts),
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}


@pytest.mark.asyncio
async def test_timestamp_replay_future(client):
    """Timestamp in future (> 60s) -> 401."""
    body = b'{"text":"hello"}'
    future_ts = int(time.time()) + 61
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers("test-secret", body, timestamp=future_ts),
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}


@pytest.mark.asyncio
async def test_timestamp_invalid_not_int(client):
    """X-Praxio-Timestamp not an int -> 401."""
    body = b'{"text":"hello"}'
    ts = int(time.time())
    sig = compute_signature("test-secret", ts, body)
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers={
                "x-praxio-timestamp": "not-a-number",
                "x-praxio-signature": sig,
                "content-type": "application/json",
            },
        )
    assert r.status_code == 401
    assert r.json() == {"detail": "unauthorized"}
