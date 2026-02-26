"""FastAPI sanitizer gateway: HMAC auth, rate limit, upstream forward."""
from __future__ import annotations

import hashlib
import json
import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app.config import (
    MAX_REQUEST_BODY_BYTES,
    VERSION,
)
from app.ratelimit import get_limiter
from app.security import client_id_from_signature, verify_signature
from app.upstream import check_health, sanitize as upstream_sanitize

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger(__name__)

app = FastAPI(title="Sanitizer Gateway", version=VERSION)


@app.middleware("http")
async def capture_raw_body_and_limit_size(request: Request, call_next):
    """Capture raw body for /sanitize and enforce 64KB limit."""
    if request.url.path != "/sanitize" or request.method != "POST":
        return await call_next(request)

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_REQUEST_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "payload_too_large"},
                )
        except ValueError:
            pass

    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_REQUEST_BODY_BYTES:
            return JSONResponse(
                status_code=413,
                content={"detail": "payload_too_large"},
            )
    request.state.raw_body = body
    # Rebuild request so the route can still read body (we'll use state.raw_body in route)
    async def receive():
        return {"type": "http.request", "body": body}

    request._receive = receive
    return await call_next(request)


@app.get("/health")
async def health():
    """No auth. Returns ok, version, upstream_ok."""
    upstream_ok = await check_health()
    return {"ok": True, "version": VERSION, "upstream_ok": upstream_ok}


@app.post("/sanitize")
async def sanitize_endpoint(request: Request) -> Response:
    """Auth required. Accepts JSON {"text": "<string>"}, forwards to upstream, adds gateway_request_id."""
    gateway_request_id = str(uuid.uuid4())

    # Content-Type
    ct = request.headers.get("content-type", "").strip().lower()
    if not ct.startswith("application/json"):
        return JSONResponse(status_code=415, content={"detail": "unsupported_media_type"})

    raw_body: bytes = getattr(request.state, "raw_body", b"")
    if not raw_body:
        raw_body = await request.body()
    if len(raw_body) > MAX_REQUEST_BODY_BYTES:
        return JSONResponse(status_code=413, content={"detail": "payload_too_large"})

    timestamp_str = request.headers.get("x-praxio-timestamp", "")
    signature_hex = request.headers.get("x-praxio-signature", "")
    client_id = client_id_from_signature(
        signature_hex,
        request.headers.get("x-praxio-client"),
    )

    # Rate limit
    limiter = get_limiter()
    if not limiter.allow(client_id):
        return JSONResponse(status_code=429, content={"detail": "rate_limited"})

    # Auth
    ok, err = verify_signature(timestamp_str, signature_hex, raw_body)
    if not ok:
        return JSONResponse(status_code=401, content={"detail": "unauthorized"})

    # Parse and validate body
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse(
            status_code=422,
            content={"detail": "invalid_json"},
        )
    if not isinstance(data, dict) or "text" not in data:
        return JSONResponse(
            status_code=422,
            content={"detail": "text_required"},
        )
    text = data["text"]
    if not isinstance(text, str):
        return JSONResponse(
            status_code=422,
            content={"detail": "text_must_be_string"},
        )

    # Call upstream
    status, body, latency_ms = await upstream_sanitize(text, gateway_request_id)

    # Safe logging: no raw text
    text_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    logger.info(
        "sanitize gateway_request_id=%s text_len=%s text_sha256=%s upstream_latency_ms=%.2f upstream_status=%s",
        gateway_request_id,
        len(text),
        text_sha,
        latency_ms,
        status,
    )

    # If upstream didn't respond (timeout/connection error)
    if status == 0:
        logger.warning(
            "upstream_unreachable gateway_request_id=%s",
            gateway_request_id,
        )
        return JSONResponse(
            status_code=502,
            content={"detail": "upstream_unreachable", "gateway_request_id": gateway_request_id},
        )

    # Pass-through upstream non-200 (preserve status + body)
    if status != 200:
        logger.warning(
            "upstream_error gateway_request_id=%s status=%s",
            gateway_request_id,
            status,
        )
        if isinstance(body, dict):
            out = {**body, "gateway_request_id": gateway_request_id}
        else:
            out = {"detail": "upstream_non_json", "body": body, "gateway_request_id": gateway_request_id}
        return JSONResponse(status_code=status, content=out)

    # Add gateway_request_id to response (success path)
    if isinstance(body, dict):
        out = {**body, "gateway_request_id": gateway_request_id}
    else:
        out = {"gateway_request_id": gateway_request_id, "result": body}
    return JSONResponse(status_code=200, content=out)
