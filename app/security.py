"""HMAC signature verification and client ID derivation."""
from __future__ import annotations

import hashlib
import hmac
import time

from app.config import GATEWAY_HMAC_SECRET, TIMESTAMP_MAX_AGE_SECONDS


def constant_time_compare(a: str | bytes, b: str | bytes) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hmac.compare_digest(a, b)


def verify_signature(timestamp_str: str, signature_hex: str, raw_body: bytes) -> tuple[bool, str | None]:
    """
    Verify X-Praxio-Timestamp and X-Praxio-Signature.
    Returns (ok, error_detail). error_detail is None when ok is True.
    """
    if not timestamp_str or not signature_hex:
        return False, "missing_headers"
    try:
        timestamp = int(timestamp_str.strip())
    except ValueError:
        return False, "invalid_timestamp"
    now = int(time.time())
    if abs(now - timestamp) > TIMESTAMP_MAX_AGE_SECONDS:
        return False, "timestamp_expired"
    # Payload = f"{timestamp}.{raw_body}" using exact raw body bytes
    payload = f"{timestamp}.".encode("utf-8") + raw_body
    expected = hmac.new(
        GATEWAY_HMAC_SECRET.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()
    if not constant_time_compare(signature_hex.strip(), expected):
        return False, "signature_mismatch"
    return True, None


def compute_signature(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Compute hex(hmac_sha256(secret, f'{timestamp}.{raw_body}')). For tests and docs."""
    payload = f"{timestamp}.".encode("utf-8") + raw_body
    return hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def client_id_from_signature(signature_hex: str, optional_header: str | None) -> str:
    """Derive rate-limit client key: X-Praxio-Client if provided, else first 12 chars of sha256(signature)."""
    if optional_header and optional_header.strip():
        return optional_header.strip()[:64]  # cap length
    return hashlib.sha256(signature_hex.encode("utf-8")).hexdigest()[:12]
