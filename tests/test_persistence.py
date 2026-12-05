"""
Persistence tests for app/db.py and app/queue.py.

All tests run entirely offline using SQLite in-memory databases and the
InMemoryQueue — no PostgreSQL or Redis required.

Coverage
  DB — init / table creation
  DB — job lifecycle: QUEUED → PROCESSING → READY_FOR_ANALYST
  DB — job lifecycle: QUEUED → PROCESSING → FAILED
  DB — job lifecycle: QUEUED → PROCESSING → FAILED_VERIFICATION
  DB — JSON column roundtrip (raw_log, sanitized_log, iocs, enrichment,
       triage_report, verification_errors)
  DB — telemetry (latency_ms, error_message)
  DB — retrieval of non-existent job returns None
  DB — multiple independent jobs don't interfere
  Queue — in-memory push / pop / length / FIFO order
  Queue — offline fallback (no REDIS_URL → InMemoryQueue)
  Queue — empty pop returns None
  Queue — reset isolates between tests
  Integration — full lifecycle through db + queue together
  HTTP — GET /triage/{job_id} 404 on unknown
  HTTP — GET /triage/{job_id} returns stored job after create + update
"""
from __future__ import annotations

import json
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app.db import (
    create_job,
    get_job,
    init_db,
    new_job_id,
    reset_db,
    update_job,
)
from app.queue import InMemoryQueue, get_queue, init_queue, reset_queue
from app.schemas import JobStatus

# ---------------------------------------------------------------------------
# Shared sample data
# ---------------------------------------------------------------------------

_RAW_LOG = {
    "event_id": "ALT-9001",
    "process": {
        "name": "powershell.exe",
        "pid": 4242,
        "command_line": "powershell.exe -EncodedCommand SQBuAHYAbwBrAGU=",
    },
    "host": "DESKTOP-ABC123",
    "src_ip": "10.0.1.55",
}

_SANITIZED_LOG = {
    "event_id": "ALT-9001",
    "process": {
        "name": "powershell.exe",
        "pid": 4242,
        "command_line": "powershell.exe -EncodedCommand SQBuAHYAbwBrAGU=",
    },
    "host": "DESKTOP-ABC123",
    "src_ip": "10.0.1.55",
}

_IOCS = {
    "alert_id": "ALT-9001",
    "iocs": [
        {"value": "10.0.1.55", "ioc_type": "ip", "confidence": 0.9, "raw_reference": "10.0.1.55"}
    ],
}

_ENRICHMENT = {
    "virustotal": [
        {"source": "virustotal", "ioc_value": "10.0.1.55", "ioc_type": "ip",
         "vt_stats": {"malicious": 5, "suspicious": 1, "harmless": 40, "undetected": 10},
         "reputation": -10, "error": None, "offline": False}
    ],
    "abuseipdb": [
        {"source": "abuseipdb", "ioc_value": "10.0.1.55", "abuse_confidence_score": 85,
         "total_reports": 42, "isp": "Some ISP", "country_code": "RU",
         "error": None, "offline": False}
    ],
}

_TRIAGE_REPORT = {
    "alert_id": "ALT-9001",
    "severity": "high",
    "summary": "Suspicious PowerShell execution detected.",
    "kill_chain_stage": "Exploitation",
    "mitre_techniques": [
        {"technique_id": "T1059.001", "technique_name": "PowerShell",
         "tactic": "Execution", "confidence": 0.95}
    ],
    "citations": [
        {"artifact": "powershell.exe", "field_path": "process.name", "relevance": "LOLBin"}
    ],
    "sigma_rule": "title: Test\nstatus: test\nlogsource:\n  product: windows\ndetection:\n  keywords:\n    - powershell\n  condition: keywords",
    "recommended_action": "Isolate host",
    "status": "READY_FOR_ANALYST",
    "iocs": None,
    "enrichment": None,
    "verification_errors": [],
}

_VERIFICATION_ERRORS = ["Hallucinated citation: 'ghost.exe' not found verbatim in telemetry"]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def db():
    """Isolated in-memory SQLite database for each test."""
    init_db("sqlite:///:memory:")
    yield
    reset_db()


@pytest.fixture()
def q():
    """Fresh in-memory queue for each test."""
    queue = init_queue(redis_url="")
    yield queue
    reset_queue()


@pytest.fixture()
def client(db):
    """FastAPI TestClient wired to the test-isolated in-memory database."""
    # Import *after* init_db so the startup no-op check sees the engine.
    from app.main import app
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


# ===========================================================================
# DATABASE TESTS
# ===========================================================================


class TestInitDB:
    def test_tables_created(self, db):
        """create_job succeeds immediately after init_db."""
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        row = get_job(jid)
        assert row is not None

    def test_new_job_id_is_uuid4(self, db):
        jid = new_job_id()
        parsed = uuid.UUID(jid, version=4)
        assert str(parsed) == jid

    def test_init_db_idempotent(self, db):
        """Calling init_db(None) a second time is a no-op (no error)."""
        init_db()  # engine already set → should not raise


class TestCreateJob:
    def test_initial_status_is_queued(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        row = get_job(jid)
        assert row["status"] == JobStatus.QUEUED.value

    def test_alert_id_stored(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-99", _RAW_LOG)
        assert get_job(jid)["alert_id"] == "ALT-99"

    def test_raw_log_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        row = get_job(jid)
        assert row["raw_log"] == _RAW_LOG

    def test_created_at_is_recent(self, db):
        before = time.time()
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        after = time.time()
        row = get_job(jid)
        assert before <= row["created_at"] <= after

    def test_optional_fields_null_on_create(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        row = get_job(jid)
        for field in ("sanitized_log", "iocs", "enrichment",
                      "triage_report", "latency_ms", "error_message"):
            assert row[field] is None, f"Expected {field} to be None"


class TestUpdateJob:
    def test_status_transition_to_processing(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, status=JobStatus.PROCESSING)
        assert get_job(jid)["status"] == "PROCESSING"

    def test_status_transition_enum_value(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, status=JobStatus.READY_FOR_ANALYST)
        assert get_job(jid)["status"] == "READY_FOR_ANALYST"

    def test_status_transition_string(self, db):
        """status may be passed as a plain string (from TriageStatus.value)."""
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, status="FAILED_VERIFICATION")
        assert get_job(jid)["status"] == "FAILED_VERIFICATION"

    def test_updated_at_advances(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        t_created = get_job(jid)["updated_at"]
        time.sleep(0.01)
        update_job(jid, status=JobStatus.PROCESSING)
        t_updated = get_job(jid)["updated_at"]
        assert t_updated > t_created

    def test_sanitized_log_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, sanitized_log=_SANITIZED_LOG)
        assert get_job(jid)["sanitized_log"] == _SANITIZED_LOG

    def test_iocs_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, iocs=_IOCS)
        assert get_job(jid)["iocs"] == _IOCS

    def test_enrichment_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, enrichment=_ENRICHMENT)
        assert get_job(jid)["enrichment"] == _ENRICHMENT

    def test_triage_report_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, triage_report=_TRIAGE_REPORT)
        assert get_job(jid)["triage_report"] == _TRIAGE_REPORT

    def test_verification_errors_roundtrip(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, verification_errors=_VERIFICATION_ERRORS)
        assert get_job(jid)["verification_errors"] == _VERIFICATION_ERRORS

    def test_latency_ms_stored(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, latency_ms=312.5)
        assert abs(get_job(jid)["latency_ms"] - 312.5) < 0.001

    def test_error_message_stored(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, error_message="Gemini API quota exceeded")
        assert get_job(jid)["error_message"] == "Gemini API quota exceeded"

    def test_multiple_fields_in_one_call(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(
            jid,
            status=JobStatus.FAILED,
            error_message="timeout",
            latency_ms=5000.0,
        )
        row = get_job(jid)
        assert row["status"] == "FAILED"
        assert row["error_message"] == "timeout"
        assert abs(row["latency_ms"] - 5000.0) < 0.001


class TestGetJob:
    def test_unknown_job_returns_none(self, db):
        assert get_job("00000000-0000-0000-0000-000000000000") is None

    def test_returns_dict(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        assert isinstance(get_job(jid), dict)

    def test_job_id_in_result(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        assert get_job(jid)["job_id"] == jid

    def test_all_expected_keys_present(self, db):
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        row = get_job(jid)
        expected_keys = {
            "job_id", "alert_id", "status", "created_at", "updated_at",
            "raw_log", "sanitized_log", "iocs", "enrichment",
            "triage_report", "verification_errors", "latency_ms", "error_message",
        }
        assert expected_keys.issubset(set(row.keys()))


class TestJobLifecycles:
    def test_lifecycle_success(self, db):
        """QUEUED → PROCESSING → READY_FOR_ANALYST"""
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        assert get_job(jid)["status"] == "QUEUED"

        update_job(jid, status=JobStatus.PROCESSING, sanitized_log=_SANITIZED_LOG)
        assert get_job(jid)["status"] == "PROCESSING"

        update_job(jid, iocs=_IOCS)
        update_job(jid, enrichment=_ENRICHMENT)
        update_job(
            jid,
            status=JobStatus.READY_FOR_ANALYST,
            triage_report=_TRIAGE_REPORT,
            verification_errors=[],
            latency_ms=800.0,
        )
        row = get_job(jid)
        assert row["status"] == "READY_FOR_ANALYST"
        assert row["triage_report"] == _TRIAGE_REPORT
        assert row["verification_errors"] == []
        assert row["latency_ms"] == pytest.approx(800.0)

    def test_lifecycle_failed(self, db):
        """QUEUED → PROCESSING → FAILED"""
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, status=JobStatus.PROCESSING)
        update_job(
            jid,
            status=JobStatus.FAILED,
            error_message="LLM API unavailable",
            latency_ms=50.0,
        )
        row = get_job(jid)
        assert row["status"] == "FAILED"
        assert row["error_message"] == "LLM API unavailable"

    def test_lifecycle_failed_verification(self, db):
        """QUEUED → PROCESSING → FAILED_VERIFICATION"""
        jid = new_job_id()
        create_job(jid, "ALT-001", _RAW_LOG)
        update_job(jid, status=JobStatus.PROCESSING)
        update_job(
            jid,
            status=JobStatus.FAILED_VERIFICATION,
            triage_report=_TRIAGE_REPORT,
            verification_errors=_VERIFICATION_ERRORS,
            latency_ms=1200.0,
        )
        row = get_job(jid)
        assert row["status"] == "FAILED_VERIFICATION"
        assert row["verification_errors"] == _VERIFICATION_ERRORS

    def test_two_jobs_independent(self, db):
        """Updates to job A must not affect job B."""
        jid_a = new_job_id()
        jid_b = new_job_id()
        create_job(jid_a, "ALT-A", _RAW_LOG)
        create_job(jid_b, "ALT-B", _RAW_LOG)

        update_job(jid_a, status=JobStatus.FAILED, error_message="err-a")
        update_job(jid_b, status=JobStatus.READY_FOR_ANALYST)

        assert get_job(jid_a)["status"] == "FAILED"
        assert get_job(jid_b)["status"] == "READY_FOR_ANALYST"
        assert get_job(jid_a)["error_message"] == "err-a"
        assert get_job(jid_b)["error_message"] is None


# ===========================================================================
# QUEUE TESTS
# ===========================================================================


class TestInMemoryQueueUnit:
    def test_push_then_pop(self, q):
        q.push("job-1")
        assert q.pop() == "job-1"

    def test_pop_empty_returns_none(self, q):
        assert q.pop() is None

    def test_length_after_push(self, q):
        q.push("a")
        q.push("b")
        assert q.length() == 2

    def test_length_after_pop(self, q):
        q.push("a")
        q.pop()
        assert q.length() == 0

    def test_fifo_order(self, q):
        for i in range(5):
            q.push(f"job-{i}")
        for i in range(5):
            assert q.pop() == f"job-{i}"

    def test_length_empty(self, q):
        assert q.length() == 0

    def test_multiple_pops_beyond_length(self, q):
        q.push("only-one")
        assert q.pop() == "only-one"
        assert q.pop() is None
        assert q.pop() is None


class TestQueueFallback:
    def test_no_redis_url_gives_in_memory(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        reset_queue()
        queue = init_queue()
        assert isinstance(queue, InMemoryQueue)
        reset_queue()

    def test_empty_redis_url_gives_in_memory(self):
        reset_queue()
        queue = init_queue(redis_url="")
        assert isinstance(queue, InMemoryQueue)
        reset_queue()

    def test_get_queue_lazy_init(self, monkeypatch):
        monkeypatch.delenv("REDIS_URL", raising=False)
        reset_queue()
        queue = get_queue()
        assert isinstance(queue, InMemoryQueue)
        reset_queue()

    def test_reset_clears_state(self):
        q1 = init_queue(redis_url="")
        q1.push("stale-job")
        reset_queue()
        q2 = init_queue(redis_url="")
        assert q2.length() == 0

    def test_init_idempotent_when_queue_exists(self):
        """init_queue(None) with existing queue → returns same instance."""
        reset_queue()
        q1 = init_queue(redis_url="")
        q1.push("marker")
        q2 = init_queue()          # None → idempotent
        assert q2.pop() == "marker"
        reset_queue()


# ===========================================================================
# INTEGRATION: DB + QUEUE TOGETHER
# ===========================================================================


class TestFullLifecycleIntegration:
    def test_job_queued_and_retrieved(self, db, q):
        jid = new_job_id()
        create_job(jid, "INT-001", _RAW_LOG)
        q.push(jid)

        assert q.length() == 1
        popped = q.pop()
        assert popped == jid
        assert q.length() == 0

        row = get_job(jid)
        assert row["status"] == "QUEUED"
        assert row["alert_id"] == "INT-001"

    def test_full_pipeline_success_state(self, db, q):
        jid = new_job_id()
        create_job(jid, "INT-002", _RAW_LOG)
        q.push(jid)

        # Simulate pipeline stages
        update_job(jid, status=JobStatus.PROCESSING, sanitized_log=_SANITIZED_LOG)
        update_job(jid, iocs=_IOCS)
        update_job(jid, enrichment=_ENRICHMENT)
        update_job(
            jid,
            status=JobStatus.READY_FOR_ANALYST,
            triage_report=_TRIAGE_REPORT,
            verification_errors=[],
            latency_ms=750.0,
        )

        row = get_job(jid)
        assert row["status"] == "READY_FOR_ANALYST"
        assert row["iocs"]["iocs"][0]["value"] == "10.0.1.55"
        assert row["enrichment"]["virustotal"][0]["vt_stats"]["malicious"] == 5
        assert row["triage_report"]["severity"] == "high"
        assert row["latency_ms"] == pytest.approx(750.0)

    def test_verification_errors_survive_roundtrip(self, db, q):
        jid = new_job_id()
        create_job(jid, "INT-003", _RAW_LOG)
        errors = [
            "Hallucinated citation: 'ghost.exe' not found",
            "pySigma validation error: Sigma rule must have a title",
        ]
        update_job(jid, status=JobStatus.FAILED_VERIFICATION, verification_errors=errors)
        assert get_job(jid)["verification_errors"] == errors

    def test_many_jobs_no_cross_contamination(self, db, q):
        ids = []
        for i in range(10):
            jid = new_job_id()
            create_job(jid, f"ALERT-{i}", {"index": i})
            q.push(jid)
            ids.append(jid)

        assert q.length() == 10

        for i, jid in enumerate(ids):
            row = get_job(jid)
            assert row["alert_id"] == f"ALERT-{i}"
            assert row["raw_log"]["index"] == i


# ===========================================================================
# HTTP ENDPOINT TESTS
# ===========================================================================


class TestHTTPEndpoints:
    def test_get_unknown_job_returns_404(self, client):
        resp = client.get("/triage/00000000-0000-0000-0000-000000000000")
        assert resp.status_code == 404

    def test_get_known_job_returns_200(self, client):
        jid = new_job_id()
        create_job(jid, "HTTP-001", _RAW_LOG)
        resp = client.get(f"/triage/{jid}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["job_id"] == jid
        assert body["alert_id"] == "HTTP-001"

    def test_get_job_after_update_reflects_new_status(self, client):
        jid = new_job_id()
        create_job(jid, "HTTP-002", _RAW_LOG)
        update_job(jid, status=JobStatus.PROCESSING, sanitized_log=_SANITIZED_LOG)
        update_job(
            jid,
            status=JobStatus.READY_FOR_ANALYST,
            triage_report=_TRIAGE_REPORT,
            verification_errors=[],
            latency_ms=100.0,
        )
        resp = client.get(f"/triage/{jid}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "READY_FOR_ANALYST"
        assert body["triage_report"]["severity"] == "high"
        assert body["latency_ms"] == pytest.approx(100.0)

    def test_get_failed_job_contains_error_message(self, client):
        jid = new_job_id()
        create_job(jid, "HTTP-003", _RAW_LOG)
        update_job(
            jid,
            status=JobStatus.FAILED,
            error_message="Quota exceeded",
            latency_ms=5.0,
        )
        resp = client.get(f"/triage/{jid}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "FAILED"
        assert body["error_message"] == "Quota exceeded"

    def test_health_endpoint(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert {"workers", "queue_depth"} <= body.keys()
