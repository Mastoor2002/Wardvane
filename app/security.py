"""
API authentication, signed webhooks and submission rate limits.

API keys
    WARDVANE_API_KEYS="name:key,name2:key2" — named keys, so actions are
    attributable and keys can be rotated one at a time. Clients send
    `X-API-Key: <key>` or `Authorization: Bearer <key>`. Keys are compared in
    constant time against every configured key.

Signed webhooks (Wazuh)
    WARDVANE_WEBHOOK_SECRET — shared secret. The sender adds
      X-Wardvane-Timestamp: <unix seconds>
      X-Wardvane-Signature: sha256=<hex HMAC-SHA256(secret, f"{timestamp}." + body)>
    Requests outside a 5-minute window, with a bad signature, or replaying a
    signature already seen are rejected.

Rate limits (protect the model budget)
    WARDVANE_RATE_LIMIT_PER_MIN (default 10) and WARDVANE_DAILY_SUBMISSIONS
    (default 200) per identity, for endpoints that trigger model calls.

Local development
    WARDVANE_AUTH=off disables API keys and webhook signatures. It is never the
    default: with auth on and no keys configured, the API refuses to start.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass

from fastapi import HTTPException, Request

logger = logging.getLogger("wardvane.security")

MIN_SECRET_LENGTH = 24
SIGNATURE_WINDOW_S = 300


@dataclass(frozen=True)
class Principal:
    name: str


ANONYMOUS_DEV = Principal("dev")


def auth_enabled() -> bool:
    return (os.environ.get("WARDVANE_AUTH") or "on").strip().lower() not in ("off", "false", "0", "no")


def _configured_keys() -> list[tuple[str, str]]:
    keys: list[tuple[str, str]] = []
    raw = os.environ.get("WARDVANE_API_KEYS") or ""
    for i, entry in enumerate(e.strip() for e in raw.split(",")):
        if not entry:
            continue
        name, sep, key = entry.partition(":")
        if not sep:
            name, key = f"key-{i + 1}", entry
        keys.append((name.strip() or f"key-{i + 1}", key.strip()))
    return keys


def validate_config() -> None:
    """Fail closed at startup instead of silently running unprotected."""
    if not auth_enabled():
        logger.warning("WARDVANE_AUTH=off: API keys and webhook signatures are DISABLED (local development only)")
        return
    keys = _configured_keys()
    if not keys:
        raise RuntimeError(
            "No API keys configured. Set WARDVANE_API_KEYS (run scripts/setup_secrets.py), "
            "or set WARDVANE_AUTH=off for local development."
        )
    short = [n for n, k in keys if len(k) < MIN_SECRET_LENGTH]
    if short:
        raise RuntimeError(f"API key(s) too short (min {MIN_SECRET_LENGTH} chars): {', '.join(short)}")
    secret = os.environ.get("WARDVANE_WEBHOOK_SECRET") or ""
    if not secret:
        logger.warning("WARDVANE_WEBHOOK_SECRET not set: POST /webhook/wazuh will reject every request")
    elif len(secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"WARDVANE_WEBHOOK_SECRET too short (min {MIN_SECRET_LENGTH} chars)")


def _presented_key(request: Request) -> str:
    key = request.headers.get("x-api-key", "")
    if not key:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer":
            key = token.strip()
    return key


def require_api_key(request: Request) -> Principal:
    """FastAPI dependency: the caller's identity, or 401."""
    if not auth_enabled():
        return ANONYMOUS_DEV
    presented = _presented_key(request).encode()
    match: str | None = None
    # Compare against every key without stopping early (no timing hint).
    for name, key in _configured_keys():
        if hmac.compare_digest(presented, key.encode()) and presented:
            match = name
    if match is None:
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key. Send it as X-API-Key or Authorization: Bearer.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return Principal(match)


# ---------------------------------------------------------------------------
# Webhook signatures
# ---------------------------------------------------------------------------

class _ReplayCache:
    """Signatures seen inside the validity window; a repeat is a replay."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_add(self, signature: str, now: float) -> bool:
        with self._lock:
            for sig, expiry in list(self._seen.items()):
                if expiry < now:
                    del self._seen[sig]
            if signature in self._seen:
                return False
            self._seen[signature] = now + 2 * SIGNATURE_WINDOW_S
            return True

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


replay_cache = _ReplayCache()


def sign_payload(secret: str, body: bytes, timestamp: int) -> str:
    """Signature header value for a webhook body (used by senders and tests)."""
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256)
    return f"sha256={mac.hexdigest()}"


def verify_webhook(request: Request, body: bytes) -> None:
    """Raise 401 unless the webhook is correctly signed, fresh and not replayed."""
    secret = os.environ.get("WARDVANE_WEBHOOK_SECRET") or ""
    if not auth_enabled() and not secret:
        return

    def reject(reason: str) -> None:
        logger.warning("rejected webhook: %s", reason)
        raise HTTPException(status_code=401, detail=f"Webhook rejected: {reason}")

    if not secret:
        reject("signing secret not configured on the server")
    ts_raw = request.headers.get("x-wardvane-timestamp", "")
    sig = request.headers.get("x-wardvane-signature", "")
    if not ts_raw or not sig:
        reject("missing X-Wardvane-Timestamp or X-Wardvane-Signature header")
    try:
        ts = int(ts_raw)
    except ValueError:
        reject("timestamp is not an integer")
    now = time.time()
    if abs(now - ts) > SIGNATURE_WINDOW_S:
        reject("timestamp outside the 5-minute window")
    if not hmac.compare_digest(sig.encode(), sign_payload(secret, body, ts).encode()):
        reject("signature does not match")
    if not replay_cache.check_and_add(sig, now):
        reject("signature already used (replay)")


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

def _int_env(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


class RateLimiter:
    """Per-identity sliding windows: submissions per minute and per day."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, identity: str) -> None:
        per_min = _int_env("WARDVANE_RATE_LIMIT_PER_MIN", 10)
        per_day = _int_env("WARDVANE_DAILY_SUBMISSIONS", 200)
        now = time.time()
        with self._lock:
            hits = self._hits.setdefault(identity, deque())
            while hits and hits[0] < now - 86400:
                hits.popleft()
            last_min = sum(1 for t in hits if t > now - 60)
            if per_min and last_min >= per_min:
                oldest = next(t for t in hits if t > now - 60)
                self._deny(f"Limit of {per_min} submissions per minute reached", oldest + 60 - now)
            if per_day and len(hits) >= per_day:
                self._deny(f"Daily limit of {per_day} submissions reached", hits[0] + 86400 - now)
            hits.append(now)

    @staticmethod
    def _deny(message: str, retry_after: float) -> None:
        raise HTTPException(
            status_code=429,
            detail=f"{message}. These limits protect the model budget; adjust them in the API's .env.",
            headers={"Retry-After": str(max(1, int(retry_after) + 1))},
        )

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()
