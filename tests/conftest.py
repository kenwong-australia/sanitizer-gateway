"""Pytest fixtures and env for tests. No real upstream calls."""
import os
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

# Set env before importing app so config is correct
os.environ.setdefault("GATEWAY_HMAC_SECRET", "test-secret")
os.environ.setdefault("UPSTREAM_BEARER", "test-bearer")
os.environ.setdefault("RATE_LIMIT_RPM", "120")

from app.main import app


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
async def client():
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac


def make_headers(secret: str, raw_body: bytes, timestamp: int | None = None) -> dict[str, str]:
    """Build X-Praxio-Timestamp and X-Praxio-Signature for a body."""
    import time
    from app.security import compute_signature

    ts = timestamp if timestamp is not None else int(time.time())
    sig = compute_signature(secret, ts, raw_body)
    return {
        "x-praxio-timestamp": str(ts),
        "x-praxio-signature": sig,
        "content-type": "application/json",
    }


@pytest.fixture
def auth_headers(raw_body: bytes) -> dict[str, str]:
    return make_headers("test-secret", raw_body)


@pytest.fixture
def raw_body() -> bytes:
    return b'{"text":"hello"}'
