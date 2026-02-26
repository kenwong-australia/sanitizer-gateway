"""Rate limit: 429 when exceeding RPM (mocked upstream)."""
import os
import time
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app
from app.ratelimit import RateLimiter, get_limiter
from app.security import compute_signature

os.environ["GATEWAY_HMAC_SECRET"] = "test-secret"
# Low RPM so we hit limit quickly
os.environ["RATE_LIMIT_RPM"] = "3"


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
    # Reset limiter so each test gets fresh buckets (module-level singleton)
    with patch("app.main.get_limiter") as mock_limiter:
        mock_limiter.return_value = RateLimiter(rpm=3)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as ac:
            yield ac


@pytest.mark.asyncio
async def test_rate_limit_429_after_exceeding(client):
    """After RPM requests in same minute, next request gets 429."""
    body = b'{"text":"x"}'
    headers = _headers(body)
    with patch("app.main.upstream_sanitize", new_callable=AsyncMock) as m:
        m.return_value = (200, {"out": "ok"}, 1.0)
        for _ in range(3):
            r = await client.post("/sanitize", content=body, headers=headers)
            assert r.status_code == 200, r.json()
        r = await client.post("/sanitize", content=body, headers=headers)
    assert r.status_code == 429
    assert r.json() == {"detail": "rate_limited"}
