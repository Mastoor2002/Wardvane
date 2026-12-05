"""
Tests for:
  app/wazuh_adapter.py    — Wazuh alert normalization (pure-function tests)
  GET  /triage            — paginated job list with optional filters
  POST /triage/{id}/decision — analyst review actions
  POST /webhook/wazuh     — Wazuh webhook ingestion (LLM pipeline mocked)

All tests run entirely offline.  LLM-dependent functions are patched so the
test suite never requires GOOGLE_API_KEY.
"""
from __future__ import annotations

import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.db import create_job, get_job, init_db, new_job_id, reset_db, update_job
from app.queue import init_queue, reset_queue
from app.schemas import AnalystDecision, JobStatus
from app.wazuh_adapter import normalize_wazuh_alert

# ---------------------------------------------------------------------------
# Fixtures  (identical pattern to test_persistence.py)
# ---------------------------------------------------------------------------

@pytest.fixture()
def db():
    init_db("sqlite:///:memory:")
    yield
    reset_db()


@pytest.fixture()
def q():
    queue = init_queue(redis_url="")
    yield queue
    reset_queue()


@pytest.fixture()
def client(db, q):
    from app.main import app
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


# ---------------------------------------------------------------------------
# Minimal Pydantic objects used in mock LLM pipeline
# ---------------------------------------------------------------------------

def _mock_triage_report():
    from app.schemas import EnrichmentBundle, ExtractedIOCs, MITRETechnique, TriageReport, TriageStatus
    return TriageReport(
        alert_id="",
        severity="high",
        summary="Mocked triage summary",
        kill_chain_stage="Exploitation",
        mitre_techniques=[
            MITRETechnique(
                technique_id="T1059.001",
                technique_name="PowerShell",
                tactic="Execution",
                confidence=0.95,
            )
        ],
        citations=[],
        sigma_rule=(
            "title: Mocked Detection\n"
            "status: test\n"
            "logsource:\n  product: windows\n"
            "detection:\n  keywords:\n    - mock\n  condition: keywords\n"
        ),
        recommended_action="Investigate immediately",
        status=TriageStatus.READY_FOR_ANALYST,
        verification_errors=[],
    )


def _mock_gate(report, _raw):
    from app.schemas import TriageStatus
    report.status = TriageStatus.READY_FOR_ANALYST
    report.verification_errors = []
    return report


@pytest.fixture()
def mock_llm(db, q):
    """Patches extract_iocs, enrich_iocs, triage_alert, gate so no LLM is called."""
    from app.schemas import EnrichmentBundle, ExtractedIOCs
    mock_iocs = ExtractedIOCs(alert_id="", iocs=[])
    mock_enrichment = EnrichmentBundle()
    mock_report = _mock_triage_report()

    with (
        patch("app.main.extract_iocs", return_value=mock_iocs),
        patch("app.main.enrich_iocs", return_value=mock_enrichment),
        patch("app.main.triage_alert", return_value=mock_report),
        patch("app.main.gate", side_effect=_mock_gate),
    ):
        yield mock_report


@pytest.fixture()
def webhook_client(mock_llm):
    from app.main import app
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


# ---------------------------------------------------------------------------
# Shared Wazuh payload
# ---------------------------------------------------------------------------

_WAZUH_BASE = {
    "id": "1706887123.11001",
    "timestamp": "2026-11-27T15:23:11.000+0000",
    "rule": {
        "level": 14,
        "description": "Windows Powershell - Base64 encoded command line",
        "id": "92010",
        "groups": ["windows", "powershell", "attack", "T1059"],
        "mitre": {
            "id": ["T1059.001"],
            "tactic": ["Execution"],
            "technique": ["Command and Scripting Interpreter: PowerShell"],
        },
    },
    "agent": {"id": "007", "name": "WORKSTATION-15", "ip": "10.0.10.15"},
    "manager": {"name": "wazuh-manager"},
    "data": {
        "win": {
            "system": {"eventID": "1", "computer": "WORKSTATION-15"},
            "eventdata": {
                "commandLine": "powershell.exe -enc JABjAD0A...",
                "user": "CORP\\charlie",
            },
        }
    },
    "location": "EventChannel",
    "full_log": "ProcessCreate: powershell.exe -enc JABjAD0A...",
}

_RAW_LOG = {
    "event_id": 1,
    "process": "cmd.exe",
    "user": "CORP\\attacker",
    "src_ip": "10.0.10.5",
}


# ===========================================================================
# TestWazuhAdapter  — pure-function tests, no HTTP
# ===========================================================================


class TestWazuhAdapter:
    def test_returns_tuple_of_two(self):
        result = normalize_wazuh_alert(_WAZUH_BASE)
        assert isinstance(result, tuple) and len(result) == 2

    def test_alert_id_prefixed_with_wazuh(self):
        alert_id, _ = normalize_wazuh_alert(_WAZUH_BASE)
        assert alert_id.startswith("WAZUH-")

    def test_alert_id_includes_wazuh_id(self):
        alert_id, _ = normalize_wazuh_alert(_WAZUH_BASE)
        assert "1706887123.11001" in alert_id

    def test_alert_id_fallback_when_id_missing(self):
        payload = {k: v for k, v in _WAZUH_BASE.items() if k != "id"}
        alert_id, _ = normalize_wazuh_alert(payload)
        assert alert_id.startswith("WAZUH-")
        assert len(alert_id) > len("WAZUH-")

    def test_alert_id_fallback_is_stable(self):
        payload = {k: v for k, v in _WAZUH_BASE.items() if k != "id"}
        id1, _ = normalize_wazuh_alert(payload)
        id2, _ = normalize_wazuh_alert(payload)
        assert id1 == id2

    def test_raw_log_has_source_wazuh(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["source"] == "wazuh"

    def test_agent_name_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["agent_name"] == "WORKSTATION-15"

    def test_agent_ip_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["agent_ip"] == "10.0.10.15"

    def test_rule_description_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert "Base64 encoded" in raw["rule_description"]

    def test_rule_level_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["rule_level"] == 14

    def test_mitre_ids_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert "T1059.001" in raw["mitre_ids"]

    def test_mitre_tactics_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert "Execution" in raw["mitre_tactics"]

    def test_data_section_preserved(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert isinstance(raw["data"], dict)
        assert "win" in raw["data"]

    def test_wazuh_original_contains_full_payload(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["wazuh_original"] == _WAZUH_BASE

    def test_full_log_preserved(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert "powershell.exe" in raw["full_log"]

    def test_missing_rule_section_handled(self):
        payload = {"id": "x.1", "agent": {"name": "host", "id": "1", "ip": "1.2.3.4"}}
        alert_id, raw = normalize_wazuh_alert(payload)
        assert raw["rule_description"] == ""
        assert raw["mitre_ids"] == []

    def test_missing_agent_section_handled(self):
        payload = {"id": "x.2", "rule": {"level": 5, "description": "test", "id": "1"}}
        _, raw = normalize_wazuh_alert(payload)
        assert raw["agent_name"] == ""
        assert raw["agent_ip"] == ""

    def test_location_preserved(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["location"] == "EventChannel"

    def test_manager_name_promoted(self):
        _, raw = normalize_wazuh_alert(_WAZUH_BASE)
        assert raw["manager_name"] == "wazuh-manager"


# ===========================================================================
# TestListEndpoint  — GET /triage
# ===========================================================================


class TestListEndpoint:
    def test_empty_list_returns_200(self, client):
        resp = client.get("/triage")
        assert resp.status_code == 200
        body = resp.json()
        assert body["jobs"] == []
        assert body["total"] == 0

    def test_list_returns_created_jobs(self, client):
        jid = new_job_id()
        create_job(jid, "ALT-LIST-001", _RAW_LOG)
        resp = client.get("/triage")
        assert resp.status_code == 200
        jobs = resp.json()["jobs"]
        assert any(j["job_id"] == jid for j in jobs)

    def test_list_total_matches_job_count(self, client):
        for i in range(3):
            create_job(new_job_id(), f"ALT-{i}", _RAW_LOG)
        body = client.get("/triage").json()
        assert body["total"] == 3
        assert len(body["jobs"]) == 3

    def test_list_filter_by_status_returns_matching(self, client):
        jid_q = new_job_id()
        jid_r = new_job_id()
        create_job(jid_q, "ALT-Q", _RAW_LOG)
        create_job(jid_r, "ALT-R", _RAW_LOG)
        update_job(jid_r, status=JobStatus.READY_FOR_ANALYST)
        resp = client.get("/triage?status=READY_FOR_ANALYST")
        jobs = resp.json()["jobs"]
        assert all(j["status"] == "READY_FOR_ANALYST" for j in jobs)
        assert any(j["job_id"] == jid_r for j in jobs)
        assert not any(j["job_id"] == jid_q for j in jobs)

    def test_list_filter_by_status_excludes_other(self, client):
        jid = new_job_id()
        create_job(jid, "ALT-X", _RAW_LOG)
        resp = client.get("/triage?status=FAILED")
        assert resp.json()["total"] == 0

    def test_list_limit_parameter(self, client):
        for i in range(10):
            create_job(new_job_id(), f"ALT-{i}", _RAW_LOG)
        body = client.get("/triage?limit=3").json()
        assert len(body["jobs"]) == 3
        assert body["total"] == 10

    def test_list_offset_parameter(self, client):
        ids = []
        for i in range(5):
            jid = new_job_id()
            create_job(jid, f"ALT-{i}", _RAW_LOG)
            ids.append(jid)
            time.sleep(0.01)  # ensure distinct timestamps

        page1 = client.get("/triage?limit=3&offset=0").json()["jobs"]
        page2 = client.get("/triage?limit=3&offset=3").json()["jobs"]
        all_ids = {j["job_id"] for j in page1 + page2}
        assert len(all_ids) == 5

    def test_list_analyst_decision_filter(self, client):
        jid_a = new_job_id()
        jid_b = new_job_id()
        create_job(jid_a, "ALT-A", _RAW_LOG)
        create_job(jid_b, "ALT-B", _RAW_LOG)
        update_job(jid_a, analyst_decision=AnalystDecision.APPROVE_SIGMA.value)
        resp = client.get(f"/triage?analyst_decision=APPROVE_SIGMA")
        jobs = resp.json()["jobs"]
        assert all(j["analyst_decision"] == "APPROVE_SIGMA" for j in jobs)
        assert not any(j["job_id"] == jid_b for j in jobs)

    def test_list_response_has_pagination_fields(self, client):
        body = client.get("/triage?limit=10&offset=5").json()
        assert body["limit"] == 10
        assert body["offset"] == 5

    def test_list_ordered_newest_first(self, client):
        for i in range(3):
            create_job(new_job_id(), f"ALT-{i}", _RAW_LOG)
            time.sleep(0.02)
        jobs = client.get("/triage").json()["jobs"]
        timestamps = [j["created_at"] for j in jobs]
        assert timestamps == sorted(timestamps, reverse=True)


# ===========================================================================
# TestDecisionEndpoint  — POST /triage/{job_id}/decision
# ===========================================================================


class TestDecisionEndpoint:
    def _create(self, client, alert_id="ALT-DEC-001"):
        jid = new_job_id()
        create_job(jid, alert_id, _RAW_LOG)
        return jid

    def test_approve_sigma_decision_recorded(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "APPROVE_SIGMA"})
        assert resp.status_code == 200
        assert resp.json()["analyst_decision"] == "APPROVE_SIGMA"

    def test_escalate_decision_recorded(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "ESCALATE"})
        assert resp.status_code == 200
        assert resp.json()["analyst_decision"] == "ESCALATE"

    def test_mark_false_positive_recorded(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "MARK_FALSE_POSITIVE"})
        assert resp.status_code == 200
        assert resp.json()["analyst_decision"] == "MARK_FALSE_POSITIVE"

    def test_close_decision_recorded(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "CLOSE"})
        assert resp.status_code == 200
        assert resp.json()["analyst_decision"] == "CLOSE"

    def test_decision_on_unknown_job_returns_404(self, client):
        resp = client.post("/triage/nonexistent-id/decision", json={"decision": "CLOSE"})
        assert resp.status_code == 404

    def test_invalid_decision_returns_422(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "INVALID_ACTION"})
        assert resp.status_code == 422

    def test_analyst_id_stored(self, client):
        jid = self._create(client)
        client.post(f"/triage/{jid}/decision", json={
            "decision": "APPROVE_SIGMA",
            "analyst_id": "analyst@corp.com",
        })
        job = get_job(jid)
        assert job["analyst_id"] == "analyst@corp.com"

    def test_note_stored(self, client):
        jid = self._create(client)
        client.post(f"/triage/{jid}/decision", json={
            "decision": "ESCALATE",
            "note": "Needs Tier 3 forensics",
        })
        job = get_job(jid)
        assert job["analyst_note"] == "Needs Tier 3 forensics"

    def test_decision_timestamp_is_set(self, client):
        before = time.time()
        jid = self._create(client)
        client.post(f"/triage/{jid}/decision", json={"decision": "CLOSE"})
        after = time.time()
        job = get_job(jid)
        assert before <= job["analyst_decision_at"] <= after

    def test_decision_response_includes_full_job(self, client):
        jid = self._create(client)
        resp = client.post(f"/triage/{jid}/decision", json={"decision": "CLOSE"})
        body = resp.json()
        assert body["job_id"] == jid
        assert body["alert_id"] == "ALT-DEC-001"

    def test_second_decision_overwrites_first(self, client):
        jid = self._create(client)
        client.post(f"/triage/{jid}/decision", json={"decision": "ESCALATE"})
        client.post(f"/triage/{jid}/decision", json={"decision": "CLOSE"})
        assert get_job(jid)["analyst_decision"] == "CLOSE"

    def test_decision_does_not_change_pipeline_status(self, client):
        jid = self._create(client)
        update_job(jid, status=JobStatus.READY_FOR_ANALYST)
        client.post(f"/triage/{jid}/decision", json={"decision": "APPROVE_SIGMA"})
        assert get_job(jid)["status"] == "READY_FOR_ANALYST"


# ===========================================================================
# TestWazuhWebhook  — POST /webhook/wazuh (LLM pipeline mocked)
# ===========================================================================


class TestWazuhWebhook:
    def test_webhook_returns_202_with_job_id(self, webhook_client):
        resp = webhook_client.post("/webhook/wazuh", json=_WAZUH_BASE)
        assert resp.status_code == 202
        body = resp.json()
        assert "job_id" in body
        assert body["status"] == "QUEUED" and body["stage"] == "queued"

    def test_webhook_alert_id_derived_from_wazuh_payload(self, webhook_client):
        resp = webhook_client.post("/webhook/wazuh", json=_WAZUH_BASE)
        job = resp.json()
        from app.db import get_job as _get_job
        stored = _get_job(job["job_id"])
        assert stored["alert_id"].startswith("WAZUH-")
        assert "1706887123.11001" in stored["alert_id"]

    def test_webhook_job_persisted_in_db(self, webhook_client):
        resp = webhook_client.post("/webhook/wazuh", json=_WAZUH_BASE)
        jid = resp.json()["job_id"]
        from app.db import get_job as _get_job
        assert _get_job(jid) is not None

    def test_webhook_accepts_minimal_payload(self, webhook_client):
        minimal = {"agent": {"id": "1", "name": "host", "ip": "1.2.3.4"}}
        resp = webhook_client.post("/webhook/wazuh", json=minimal)
        assert resp.status_code == 202

    def test_webhook_triage_result_included_in_response(self, webhook_client):
        resp = webhook_client.post("/webhook/wazuh?wait=true", json=_WAZUH_BASE)
        assert resp.status_code == 200
        body = resp.json()
        assert "severity" in body
        assert "status" in body
