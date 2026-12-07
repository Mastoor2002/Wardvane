"""Shared test setup.

Most tests exercise pipeline behaviour, not authentication, so API keys are
switched off by default here. tests/test_security.py turns them back on.
"""
import pytest


@pytest.fixture(autouse=True)
def _auth_off_by_default(monkeypatch):
    monkeypatch.setenv("WARDVANE_AUTH", "off")
    monkeypatch.delenv("WARDVANE_WEBHOOK_SECRET", raising=False)
    from app.security import rate_limiter, replay_cache
    rate_limiter.reset()
    replay_cache.clear()
    yield
    rate_limiter.reset()
    replay_cache.clear()
