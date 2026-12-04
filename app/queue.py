"""
Job queue — Redis (when REDIS_URL is set) or in-memory deque fallback.

The in-memory queue is thread-safe and suitable for single-process use and
all offline / test scenarios.  The Redis queue enables multi-worker
deployments.

Both backends expose the same interface:
    push(job_id)  — enqueue a job ID
    pop()         — dequeue the oldest job ID, or None if empty
    length()      — current queue depth

Test isolation: call init_queue(redis_url="") to get a fresh in-memory
queue, then reset_queue() in teardown.
"""
from __future__ import annotations

import os
import threading
from collections import deque


# ---------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------

class InMemoryQueue:
    """Thread-safe FIFO queue backed by a collections.deque."""

    def __init__(self) -> None:
        self._q: deque[str] = deque()
        self._lock = threading.Lock()

    def push(self, job_id: str) -> None:
        with self._lock:
            self._q.append(job_id)

    def pop(self) -> str | None:
        with self._lock:
            try:
                return self._q.popleft()
            except IndexError:
                return None

    def length(self) -> int:
        with self._lock:
            return len(self._q)


class RedisQueue:
    """FIFO queue backed by a Redis list (RPUSH / BLPOP pattern)."""

    def __init__(self, redis_url: str, queue_name: str = "soc_triage_jobs") -> None:
        import redis as _redis
        self._client = _redis.from_url(redis_url, decode_responses=True)
        self._name = queue_name

    def push(self, job_id: str) -> None:
        self._client.rpush(self._name, job_id)

    def pop(self) -> str | None:
        return self._client.lpop(self._name)  # None if empty

    def length(self) -> int:
        return self._client.llen(self._name)


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_queue: InMemoryQueue | RedisQueue | None = None


def init_queue(redis_url: str | None = None) -> InMemoryQueue | RedisQueue:
    """Initialise the queue singleton.

    Key resolution (same semantics as db.init_db):
      redis_url=None and queue already set → no-op, return existing queue
      redis_url=""    → force in-memory (useful in tests)
      redis_url=None  → read REDIS_URL env var; fall back to in-memory
      redis_url="redis://..." → use Redis
    """
    global _queue
    if redis_url is None and _queue is not None:
        return _queue

    url = redis_url if redis_url is not None else os.environ.get("REDIS_URL", "")
    if url:
        try:
            _queue = RedisQueue(url)
        except Exception:
            _queue = InMemoryQueue()
    else:
        _queue = InMemoryQueue()
    return _queue


def get_queue() -> InMemoryQueue | RedisQueue:
    """Return the active queue, lazily initialising if needed."""
    if _queue is None:
        return init_queue()
    return _queue


def reset_queue() -> None:
    """Clear the queue singleton — used for test isolation."""
    global _queue
    _queue = None
