# Sanitizer Gateway

Production-minded FastAPI gateway that Vercel can call over public HTTPS. It authenticates callers with HMAC, rate-limits by client, and forwards requests to a private Mac mini sanitizer wrapper over Tailscale.

## Features

- **HMAC auth**: `X-Praxio-Timestamp` + `X-Praxio-Signature` (hex of `HMAC-SHA256(secret, f"{timestamp}.{raw_body}")`).
- **Rate limiting**: In-memory token bucket per client (default 120 RPM); 429 when exceeded.
- **Upstream**: Forwards `POST /sanitize` to `UPSTREAM_URL` with `Authorization: Bearer <token>`; adds `gateway_request_id` to response.
- **Security**: 64KB request limit (413), `application/json` only for `/sanitize` (415), timeouts, no raw text in logs.

## Local run

1. **Create env from example**

   ```bash
   cp .env.example .env
   # Edit .env and set GATEWAY_HMAC_SECRET and UPSTREAM_BEARER (no real secrets in repo).
   ```

2. **Install and run**

   ```bash
   make install   # or: pip install -r requirements-dev.txt
   make dev      # runs uvicorn with .env loaded (scripts/run_dev.sh)
   ```

   Server listens at `http://0.0.0.0:8000`.

## Sanity check (exact commands)

1. **Create .env from .env.example**

   ```bash
   cp .env.example .env
   ```

   Set in `.env` at least:

   - `GATEWAY_HMAC_SECRET=your_secret`
   - `UPSTREAM_BEARER=your_upstream_token` (if you hit a real upstream)

2. **Run the server**

   ```bash
   make dev
   ```

3. **Compute signature and call `/sanitize` (Python one-liner)**

   ```bash
   # Replace YOUR_SECRET with the same value as GATEWAY_HMAC_SECRET in .env
   BODY='{"text":"hello world"}'
   TS=$(date +%s)
   SIG=$(python3 -c "
   import hmac, hashlib, sys
   ts = sys.argv[1]
   body = sys.argv[2].encode('utf-8')
   payload = (ts + '.').encode('utf-8') + body
   print(hmac.new(b'YOUR_SECRET', payload, hashlib.sha256).hexdigest())
   " "$TS" "$BODY")
   curl -s -X POST http://127.0.0.1:8000/sanitize \
     -H "Content-Type: application/json" \
     -H "X-Praxio-Timestamp: $TS" \
     -H "X-Praxio-Signature: $SIG" \
     -d "$BODY"
   ```

   Or use a small script (Python):

   ```python
   import hmac
   import hashlib
   import time
   import requests

   secret = "YOUR_SECRET"
   body = b'{"text":"hello"}'
   ts = int(time.time())
   payload = f"{ts}.".encode() + body
   sig = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()

   r = requests.post(
       "http://127.0.0.1:8000/sanitize",
       data=body,
       headers={
           "Content-Type": "application/json",
           "X-Praxio-Timestamp": str(ts),
           "X-Praxio-Signature": sig,
       },
   )
   print(r.status_code, r.json())
   ```

   Node (signature only):

   ```javascript
   const crypto = require("crypto");
   const secret = "YOUR_SECRET";
   const body = Buffer.from(JSON.stringify({ text: "hello" }), "utf8");
   const ts = Math.floor(Date.now() / 1000);
   const payload = Buffer.concat([Buffer.from(ts + ".", "utf8"), body]);
   const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
   // Then send headers: X-Praxio-Timestamp: ts, X-Praxio-Signature: sig
   ```

4. **Health (no auth)**

   ```bash
   curl -s http://127.0.0.1:8000/health
   ```

   Expected: `{"ok":true,"version":"0.1.0","upstream_ok":true|false}`.

## Deployment (Linux VM: systemd + Caddy)

1. **Install app**

   - Clone repo (or copy `app/`, `requirements.txt`, `scripts/`) to e.g. `/opt/sanitizer-gateway`.
   - Create `/opt/sanitizer-gateway/.env` from `.env.example` and set production secrets.
   - `python3.11 -m venv /opt/sanitizer-gateway/venv`, `venv/bin/pip install -r requirements.txt`.

2. **Systemd unit** (`/etc/systemd/system/sanitizer-gateway.service`)

   ```ini
   [Unit]
   Description=Sanitizer Gateway
   After=network.target

   [Service]
   Type=simple
   User=www-data
   WorkingDirectory=/opt/sanitizer-gateway
   EnvironmentFile=/opt/sanitizer-gateway/.env
   ExecStart=/opt/sanitizer-gateway/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

   Then: `systemctl daemon-reload`, `systemctl enable --now sanitizer-gateway`.

3. **Caddy reverse proxy** (public HTTPS, proxy to localhost:8000)

   Example Caddyfile snippet:

   ```
   your-domain.com {
       reverse_proxy 127.0.0.1:8000
   }
   ```

   Reload Caddy so it terminates TLS and forwards to the gateway.

## API

| Endpoint        | Auth   | Description |
|----------------|--------|-------------|
| `GET /health`  | No     | `{"ok": true, "version": "...", "upstream_ok": true/false}` |
| `POST /sanitize` | HMAC | JSON `{"text": "<string>"}` → upstream response + `gateway_request_id` |

**Errors**

- 401 `{"detail":"unauthorized"}` — missing/invalid HMAC or timestamp.
- 413 `{"detail":"payload_too_large"}` — body > 64KB.
- 415 — non–`application/json` for `/sanitize`.
- 422 — invalid JSON or missing/non-string `text`.
- 429 `{"detail":"rate_limited"}` — rate limit exceeded.
- 502 `{"detail":"upstream_error"}` — upstream error or timeout.

## Environment (.env.example)

| Variable              | Description |
|-----------------------|-------------|
| `UPSTREAM_URL`        | Upstream sanitize URL (default `http://100.72.233.88:8787/sanitize`) |
| `UPSTREAM_BEARER`     | Bearer token for upstream |
| `GATEWAY_HMAC_SECRET` | Secret for HMAC signature (shared with Vercel) |
| `UPSTREAM_TIMEOUT_S`  | Upstream request timeout (default `2.5`) |
| `RATE_LIMIT_RPM`      | Requests per minute per client (default `120`) |

## Development

- `make test` — run tests (upstream is mocked; no real network).
- `make format` — format and fix with ruff.
- `make lint` — check only.

## Repo layout

- `app/main.py` — FastAPI app, middleware, routes
- `app/config.py` — env parsing
- `app/security.py` — HMAC verify, client_id
- `app/ratelimit.py` — token bucket per client
- `app/upstream.py` — httpx upstream client
- `tests/` — pytest (signature, replay, rate limit, payload, health, errors)
- `scripts/run_dev.sh` — load .env and run uvicorn
- `Makefile`, `Dockerfile`, `.env.example`
