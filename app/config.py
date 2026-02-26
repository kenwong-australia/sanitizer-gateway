"""Environment configuration. No secrets in defaults."""
from __future__ import annotations

import os


def _str(key: str, default: str) -> str:
    return os.environ.get(key, default).strip()


def _int(key: str, default: int) -> int:
    v = os.environ.get(key)
    if v is None:
        return default
    try:
        return int(v.strip())
    except ValueError:
        return default


def _float(key: str, default: float) -> float:
    v = os.environ.get(key)
    if v is None:
        return default
    try:
        return float(v.strip())
    except ValueError:
        return default


# Upstream
UPSTREAM_URL = _str("UPSTREAM_URL", "http://100.72.233.88:8787/sanitize").rstrip("/")
UPSTREAM_BASE = UPSTREAM_URL.rsplit("/", 1)[0]  # base for /health
UPSTREAM_SANITIZE_PATH = "/sanitize"
UPSTREAM_BEARER = _str("UPSTREAM_BEARER", "")
UPSTREAM_TIMEOUT_S = _float("UPSTREAM_TIMEOUT_S", 2.5)
UPSTREAM_HEALTH_TIMEOUT_S = 1.0

# Gateway auth
GATEWAY_HMAC_SECRET = _str("GATEWAY_HMAC_SECRET", "")
TIMESTAMP_MAX_AGE_SECONDS = 60

# Rate limit
RATE_LIMIT_RPM = _int("RATE_LIMIT_RPM", 120)

# Request limits
MAX_REQUEST_BODY_BYTES = 64 * 1024  # 64KB

# Version (exposed in /health)
VERSION = "0.1.0"
