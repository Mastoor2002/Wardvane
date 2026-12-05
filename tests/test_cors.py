"""The API only answers browser requests from the analyst workbench's origin."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _preflight(origin: str):
    return client.options(
        "/triage",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type",
        },
    )


def test_workbench_origin_allowed():
    resp = _preflight("http://localhost:3000")
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_other_origins_refused():
    resp = _preflight("https://evil.example.com")
    assert resp.headers.get("access-control-allow-origin") is None


def test_no_wildcard_origin():
    resp = _preflight("http://localhost:3000")
    assert resp.headers.get("access-control-allow-origin") != "*"
