"""HTTP client for the upstream sanitizer service."""
from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from app.config import (
    UPSTREAM_BASE,
    UPSTREAM_BEARER,
    UPSTREAM_HEALTH_TIMEOUT_S,
    UPSTREAM_TIMEOUT_S,
)
from app.config import UPSTREAM_URL as UPSTREAM_SANITIZE_URL

logger = logging.getLogger(__name__)


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {UPSTREAM_BEARER}", "Content-Type": "application/json"}


async def check_health() -> bool:
    """
    Check upstream health: try GET .../health first; if not available, POST /sanitize with dummy text.
    Timeout 1.0s. Returns True if upstream is ok.
    """
    async with httpx.AsyncClient(timeout=UPSTREAM_HEALTH_TIMEOUT_S) as client:
        base = UPSTREAM_BASE.rstrip("/")
        health_url = base + "/health"
        try:
            r = await client.get(health_url, headers=_headers())
            if r.status_code == 200:
                return True
        except Exception as e:
            logger.debug("Upstream GET /health failed: %s", e)
        try:
            r = await client.post(
                UPSTREAM_SANITIZE_URL,
                json={"text": "health-check"},
                headers=_headers(),
                timeout=UPSTREAM_HEALTH_TIMEOUT_S,
            )
            return r.status_code == 200
        except Exception as e:
            logger.debug("Upstream POST /sanitize health check failed: %s", e)
    return False


async def sanitize(text: str, request_id: str) -> tuple[int, Any, float]:
    """
    POST /sanitize with {"text": text}. Returns (status_code, response_body, latency_ms).
    response_body is parsed JSON or raw response for non-200.
    """
    async with httpx.AsyncClient(timeout=UPSTREAM_TIMEOUT_S) as client:
        start = time.monotonic()
        try:
            r = await client.post(
                UPSTREAM_SANITIZE_URL,
                json={"text": text},
                headers=_headers(),
            )
            elapsed_ms = (time.monotonic() - start) * 1000
            try:
                body = r.json()
            except Exception:
                body = r.text or ""
            return r.status_code, body, elapsed_ms
        except httpx.TimeoutException:
            elapsed_ms = (time.monotonic() - start) * 1000
            return 0, None, elapsed_ms
        except Exception as e:
            elapsed_ms = (time.monotonic() - start) * 1000
            logger.debug("Upstream request failed: %s", e)
            return 0, None, elapsed_ms
