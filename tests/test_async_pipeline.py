"""Background triage: instant 202, live stages, worker processing, restart recovery."""
from __future__ import annotations

import threading
import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.db import create_job, get_job, init_db, new_job_id, reset_db, update_job
from app.queue import get_queue, init_queue, reset_queue
from app.schemas import EnrichmentBundle, ExtractedIOCs, JobStatus

from tests.test_wazuh_and_review import _mock_gate, _mock_triage_report

ALERT = {"alert_id": "ASYNC-1", "raw_log": {"process_name": "powershell.exe", "source": "sysmon"}}


@pytest.fixture()
def env(monkeypatch):
    monkeypatch.setenv("WARDVANE_WORKERS", "2")
    init_db("sqlite:///:memory:")
    init_queue(redis_url="")
    yield
    reset_queue()
    reset_db()


def _patched(triage_side_effect=None):
    """Patch the model-calling steps; triage can be slowed or made to fail."""
    report = _mock_triage_report()
    triage = patch("app.main.triage_alert", side_effect=triage_side_effect or (lambda *a, **k: report))
    return (
        patch("app.main.extract_iocs", return_value=ExtractedIOCs(alert_id="", iocs=[])),
        patch("app.main.enrich_iocs", return_value=EnrichmentBundle()),
        triage,
        patch("app.main.gate", side_effect=_mock_gate),
    )


def _wait_for(job_id: str, statuses: set[str], timeout: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = get_job(job_id)
        if job and job["status"] in statuses:
            return job
        time.sleep(0.05)
    raise AssertionError(f"job {job_id} never reached {statuses}; last={get_job(job_id)}")


class TestAsyncSubmit:
    def test_post_returns_202_immediately_then_worker_finishes(self, env):
        release = threading.Event()
        report = _mock_triage_report()

        def slow_triage(*a, **k):
            release.wait(5)
            return report

        p1, p2, p3, p4 = _patched(slow_triage)
        with p1, p2, p3, p4:
            from app.main import app
            with TestClient(app) as client:
                t0 = time.monotonic()
                resp = client.post("/triage", json=ALERT)
                assert time.monotonic() - t0 < 2.0          # did not wait for the model
                assert resp.status_code == 202
                body = resp.json()
                assert body["status"] == "QUEUED" and body["stage"] == "queued"
                jid = body["job_id"]

                running = _wait_for(jid, {"PROCESSING"})
                assert running["stage"] == "triaging"        # live stage while the model runs
                release.set()
                done = _wait_for(jid, {"READY_FOR_ANALYST"})
                assert done["stage"] == "done"
                assert done["triage_report"]["severity"] == "high"

    def test_wait_true_returns_finished_report(self, env):
        p1, p2, p3, p4 = _patched()
        with p1, p2, p3, p4:
            from app.main import app
            with TestClient(app) as client:
                resp = client.post("/triage?wait=true", json=ALERT)
                assert resp.status_code == 200
                assert resp.json()["status"] == "READY_FOR_ANALYST"
                assert get_queue().length() == 0             # never queued, so never run twice

    def test_failure_in_background_marks_job_failed(self, env):
        def boom(*a, **k):
            raise RuntimeError("model unavailable")

        p1, p2, p3, p4 = _patched(boom)
        with p1, p2, p3, p4:
            from app.main import app
            with TestClient(app) as client:
                jid = client.post("/triage", json=ALERT).json()["job_id"]
                job = _wait_for(jid, {"FAILED"})
                assert "model unavailable" in job["error_message"]
                # the worker survives and handles the next job
                jid2 = client.post("/triage", json=ALERT).json()["job_id"]
                _wait_for(jid2, {"FAILED"})

    def test_workers_disabled_falls_back_to_synchronous(self, env, monkeypatch):
        monkeypatch.setenv("WARDVANE_WORKERS", "0")
        p1, p2, p3, p4 = _patched()
        with p1, p2, p3, p4:
            from app.main import app
            with TestClient(app) as client:
                resp = client.post("/triage", json=ALERT)
                assert resp.status_code == 200
                assert resp.json()["status"] == "READY_FOR_ANALYST"


class TestRestartRecovery:
    def test_queued_jobs_requeued_and_interrupted_jobs_failed(self, env, monkeypatch):
        monkeypatch.setenv("WARDVANE_WORKERS", "0")             # inspect the queue, don't drain it
        queued, interrupted = new_job_id(), new_job_id()
        create_job(queued, "Q-1", {"a": 1})
        create_job(interrupted, "P-1", {"a": 1})
        update_job(interrupted, status=JobStatus.PROCESSING, stage="triaging")

        from app.main import app
        with TestClient(app):
            assert get_queue().pop() == queued
            assert get_queue().pop() is None
            job = get_job(interrupted)
            assert job["status"] == "FAILED" and job["stage"] == "failed"
            assert "Resubmit" in job["error_message"]


class TestSamplesAndHealth:
    def test_samples_hide_labels(self, env):
        from app.main import app
        with TestClient(app) as client:
            samples = client.get("/samples").json()["samples"]
        assert len(samples) == 20
        first = samples[0]
        assert first["sample_id"] == "SAMPLE-01" and first["raw_log"]
        flat = str(samples)
        for leak in ("BENIGN-", "MALICIOUS-", "expected_mitre", "'label'", "is_injection"):
            assert leak not in flat

    def test_health_reports_workers_and_queue(self, env):
        from app.main import app
        with TestClient(app) as client:
            body = client.get("/health").json()
        assert body["status"] == "ok" and body["workers"] == 2 and body["queue_depth"] == 0


class TestMigration:
    def test_stage_column_added_to_old_database(self, tmp_path):
        from sqlalchemy import create_engine, inspect, text
        url = f"sqlite:///{tmp_path / 'old.db'}"
        eng = create_engine(url)
        with eng.begin() as c:   # a database created before the `stage` column existed
            c.execute(text("CREATE TABLE triage_jobs (job_id VARCHAR(36) PRIMARY KEY, alert_id VARCHAR(255) NOT NULL, "
                           "status VARCHAR(50) NOT NULL, created_at FLOAT NOT NULL, updated_at FLOAT NOT NULL, raw_log TEXT, "
                           "sanitized_log TEXT, iocs TEXT, enrichment TEXT, triage_report TEXT, verification_errors TEXT, "
                           "latency_ms FLOAT, error_message TEXT, analyst_decision VARCHAR(50), analyst_decision_at FLOAT, "
                           "analyst_id VARCHAR(255), analyst_note TEXT)"))
        eng.dispose()
        init_db(url)
        try:
            cols = {c["name"] for c in inspect(create_engine(url)).get_columns("triage_jobs")}
            assert "stage" in cols
        finally:
            reset_db()
