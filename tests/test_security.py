"""API keys, signed Wazuh webhooks and submission rate limits."""
from __future__ import annotations

import json
import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.db import create_job, get_job, init_db, new_job_id, reset_db
from app.queue import init_queue, reset_queue
from app.schemas import EnrichmentBundle, ExtractedIOCs
from app.security import sign_payload

from tests.test_wazuh_and_review import _WAZUH_BASE, _mock_gate, _mock_triage_report

OWAIS_KEY = "owais-" + "k" * 30
CLI_KEY = "cli-" + "c" * 30
SECRET = "s" * 40
ALERT = {"alert_id": "SEC-1", "raw_log": {"process_name": "cmd.exe"}}


@pytest.fixture()
def secure(monkeypatch):
    monkeypatch.setenv("WARDVANE_AUTH", "on")
    monkeypatch.setenv("WARDVANE_API_KEYS", f"owais:{OWAIS_KEY},cli:{CLI_KEY}")
    monkeypatch.setenv("WARDVANE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("WARDVANE_WORKERS", "0")      # run inline so results are immediate
    init_db("sqlite:///:memory:")
    init_queue(redis_url="")
    report = _mock_triage_report()
    with (
        patch("app.main.extract_iocs", return_value=ExtractedIOCs(alert_id="", iocs=[])),
        patch("app.main.enrich_iocs", return_value=EnrichmentBundle()),
        patch("app.main.triage_alert", return_value=report),
        patch("app.main.gate", side_effect=_mock_gate),
    ):
        from app.main import app
        with TestClient(app) as client:
            yield client
    reset_queue()
    reset_db()


def _key(k: str) -> dict:
    return {"X-API-Key": k}


def _signed(body: bytes, ts: int | None = None, secret: str = SECRET) -> dict:
    ts = int(time.time()) if ts is None else ts
    return {"Content-Type": "application/json", "X-Wardvane-Timestamp": str(ts),
            "X-Wardvane-Signature": sign_payload(secret, body, ts)}


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------

class TestApiKeys:
    @pytest.mark.parametrize("method,path", [
        ("get", "/triage"), ("get", "/samples"), ("get", "/triage/x"),
        ("post", "/triage/x/decision"), ("post", "/triage"),
    ])
    def test_every_data_endpoint_requires_a_key(self, secure, method, path):
        resp = secure.post(path, json={}) if method == "post" else secure.get(path)
        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"

    def test_wrong_key_rejected(self, secure):
        assert secure.get("/triage", headers=_key("owais-" + "x" * 30)).status_code == 401
        assert secure.get("/triage", headers=_key("")).status_code == 401

    def test_x_api_key_and_bearer_both_accepted(self, secure):
        assert secure.get("/triage", headers=_key(OWAIS_KEY)).status_code == 200
        assert secure.get("/triage", headers={"Authorization": f"Bearer {CLI_KEY}"}).status_code == 200

    def test_health_is_public_and_reports_auth(self, secure):
        resp = secure.get("/health")
        assert resp.status_code == 200 and resp.json()["auth"] == "on"

    def test_submit_with_key_works(self, secure):
        resp = secure.post("/triage", json=ALERT, headers=_key(OWAIS_KEY))
        assert resp.status_code == 200 and resp.json()["status"] == "READY_FOR_ANALYST"

    def test_decision_attributed_to_key_name(self, secure):
        jid = new_job_id()
        create_job(jid, "SEC-2", {"a": 1})
        secure.post(f"/triage/{jid}/decision", json={"decision": "CLOSE"}, headers=_key(CLI_KEY))
        assert get_job(jid)["analyst_id"] == "cli"
        secure.post(f"/triage/{jid}/decision", json={"decision": "CLOSE", "analyst_id": "Owais M"},
                    headers=_key(CLI_KEY))
        assert get_job(jid)["analyst_id"] == "Owais M"


class TestStartupFailsClosed:
    def test_no_keys_refuses_to_start(self, monkeypatch):
        monkeypatch.setenv("WARDVANE_AUTH", "on")
        monkeypatch.delenv("WARDVANE_API_KEYS", raising=False)
        init_db("sqlite:///:memory:")
        try:
            from app.main import app
            with pytest.raises(RuntimeError, match="No API keys configured"):
                with TestClient(app):
                    pass
        finally:
            reset_db()

    def test_short_key_refuses_to_start(self, monkeypatch):
        from app.security import validate_config
        monkeypatch.setenv("WARDVANE_AUTH", "on")
        monkeypatch.setenv("WARDVANE_API_KEYS", "owais:short")
        with pytest.raises(RuntimeError, match="too short"):
            validate_config()

    def test_short_webhook_secret_refuses_to_start(self, monkeypatch):
        from app.security import validate_config
        monkeypatch.setenv("WARDVANE_AUTH", "on")
        monkeypatch.setenv("WARDVANE_API_KEYS", f"owais:{OWAIS_KEY}")
        monkeypatch.setenv("WARDVANE_WEBHOOK_SECRET", "tiny")
        with pytest.raises(RuntimeError, match="WEBHOOK_SECRET too short"):
            validate_config()


# ---------------------------------------------------------------------------
# Signed webhooks
# ---------------------------------------------------------------------------

class TestWebhookSignatures:
    body = json.dumps(_WAZUH_BASE).encode()

    def test_valid_signature_accepted(self, secure):
        resp = secure.post("/webhook/wazuh", content=self.body, headers=_signed(self.body))
        assert resp.status_code == 200
        assert get_job(resp.json()["job_id"])["alert_id"].startswith("WAZUH-")

    def test_unsigned_rejected(self, secure):
        resp = secure.post("/webhook/wazuh", content=self.body, headers={"Content-Type": "application/json"})
        assert resp.status_code == 401 and "missing" in resp.json()["detail"]

    def test_api_key_is_not_enough(self, secure):
        resp = secure.post("/webhook/wazuh", content=self.body,
                           headers={"Content-Type": "application/json", **_key(OWAIS_KEY)})
        assert resp.status_code == 401

    def test_tampered_body_rejected(self, secure):
        headers = _signed(self.body)
        tampered = self.body.replace(b"WORKSTATION-15", b"WORKSTATION-99")
        resp = secure.post("/webhook/wazuh", content=tampered, headers=headers)
        assert resp.status_code == 401 and "does not match" in resp.json()["detail"]

    def test_wrong_secret_rejected(self, secure):
        resp = secure.post("/webhook/wazuh", content=self.body, headers=_signed(self.body, secret="w" * 40))
        assert resp.status_code == 401

    def test_stale_timestamp_rejected(self, secure):
        old = int(time.time()) - 600
        resp = secure.post("/webhook/wazuh", content=self.body, headers=_signed(self.body, ts=old))
        assert resp.status_code == 401 and "window" in resp.json()["detail"]

    def test_replay_rejected(self, secure):
        headers = _signed(self.body)
        assert secure.post("/webhook/wazuh", content=self.body, headers=headers).status_code == 200
        again = secure.post("/webhook/wazuh", content=self.body, headers=headers)
        assert again.status_code == 401 and "replay" in again.json()["detail"]

    def test_invalid_json_after_valid_signature(self, secure):
        body = b"not json"
        resp = secure.post("/webhook/wazuh", content=body, headers=_signed(body))
        assert resp.status_code == 422

    def test_no_secret_configured_rejects_everything(self, secure, monkeypatch):
        monkeypatch.delenv("WARDVANE_WEBHOOK_SECRET")
        resp = secure.post("/webhook/wazuh", content=self.body, headers=_signed(self.body))
        assert resp.status_code == 401 and "not configured" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# Rate limits
# ---------------------------------------------------------------------------

class TestRateLimits:
    def test_per_minute_limit_per_key(self, secure, monkeypatch):
        monkeypatch.setenv("WARDVANE_RATE_LIMIT_PER_MIN", "2")
        for _ in range(2):
            assert secure.post("/triage", json=ALERT, headers=_key(OWAIS_KEY)).status_code == 200
        blocked = secure.post("/triage", json=ALERT, headers=_key(OWAIS_KEY))
        assert blocked.status_code == 429
        assert int(blocked.headers["retry-after"]) >= 1
        assert "per minute" in blocked.json()["detail"]
        # another key has its own budget
        assert secure.post("/triage", json=ALERT, headers=_key(CLI_KEY)).status_code == 200

    def test_daily_limit(self, secure, monkeypatch):
        monkeypatch.setenv("WARDVANE_RATE_LIMIT_PER_MIN", "0")   # 0 = no per-minute limit
        monkeypatch.setenv("WARDVANE_DAILY_SUBMISSIONS", "3")
        codes = [secure.post("/triage", json=ALERT, headers=_key(OWAIS_KEY)).status_code for _ in range(4)]
        assert codes == [200, 200, 200, 429]

    def test_reads_are_not_rate_limited(self, secure, monkeypatch):
        monkeypatch.setenv("WARDVANE_RATE_LIMIT_PER_MIN", "1")
        assert all(secure.get("/triage", headers=_key(OWAIS_KEY)).status_code == 200 for _ in range(5))

    def test_webhook_rate_limited(self, secure, monkeypatch):
        monkeypatch.setenv("WARDVANE_RATE_LIMIT_PER_MIN", "1")
        body = json.dumps(_WAZUH_BASE).encode()
        assert secure.post("/webhook/wazuh", content=body, headers=_signed(body)).status_code == 200
        body2 = json.dumps({**_WAZUH_BASE, "id": "2"}).encode()
        assert secure.post("/webhook/wazuh", content=body2, headers=_signed(body2)).status_code == 429
