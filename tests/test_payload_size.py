"""Payload size limit: 413 when body > 64KB."""
import time
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.security import compute_signature

import os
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
async def test_payload_over_64kb_413(client):
    """Body larger than 64KB -> 413 payload_too_large."""
    # 64KB + 1 byte total body
    big_text = "x" * (64 * 1024 - 10)  # {"text":"..."} adds 10 chars
    body = ('{"text":"' + big_text + '"}').encode("utf-8")
    assert len(body) > 64 * 1024, f"body len {len(body)}"
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock):
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers(body),
        )
    assert r.status_code == 413
    assert r.json() == {"detail": "payload_too_large"}


@pytest.mark.asyncio
async def test_payload_under_64kb_ok(client):
    """Body under 64KB with valid auth -> not 413 (may 200 or 502)."""
    body = b'{"text":"small"}'
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (200, {"sanitized": "small"}, 1.0)
        r = await client.post(
            "/sanitize",
            content=body,
            headers=_headers(body),
        )
    assert r.status_code == 200
    assert r.status_code != 413
