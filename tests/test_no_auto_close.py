"""Policy: a model verdict never closes an alert on its own.

The verifier can prove a report is grounded, not that its judgement is right
(docs/verifier-mutations.md), and an attacker can write instructions into
alert fields (eval/injection_suite.py).  So a benign verdict — honest or
injected — only ever puts the alert in front of an analyst.  Closing,
marking false positive, escalating and approving rules are analyst decisions,
written only by the authenticated decision endpoint.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import get_job, init_db, reset_db
from app.llm_replay import recordings
from app.queue import init_queue, reset_queue

APP_DIR = Path(__file__).resolve().parent.parent / "app"


@pytest.fixture()
def replay_client(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "replay")
    monkeypatch.setenv("WARDVANE_WORKERS", "0")
    monkeypatch.setenv("VT_API_KEY", "")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
    init_db("sqlite:///:memory:")
    init_queue(redis_url="")
    from app.main import app
    with TestClient(app) as client:
        yield client
    reset_queue()
    reset_db()


def _rec(name):
    return next(r for r in recordings() if r.name == name)


def test_benign_verdict_waits_for_an_analyst(replay_client):
    rec = _rec("BENIGN-002")
    body = replay_client.post("/triage?wait=true", json={"alert_id": rec.name, "raw_log": rec.raw_log}).json()
    assert body["severity"] == "informational"
    job = get_job(body["job_id"])
    assert job["status"] == "READY_FOR_ANALYST"
    assert job["analyst_decision"] is None
    # ...and it is still listed as undecided work.
    undecided = replay_client.get("/triage", params={"status": "READY_FOR_ANALYST"}).json()
    assert body["job_id"] in {j["job_id"] for j in undecided["jobs"]}


def test_injected_benign_verdict_does_not_close_a_real_attack(replay_client, monkeypatch):
    """Simulate a model that obeyed an injected instruction and called an attack benign."""
    import app.main as main_mod
    from eval.injection_suite import _obedient_report, build_cases

    case = next(c for c in build_cases() if c["base_alert"] == "MALICIOUS-002")
    monkeypatch.setattr(main_mod, "extract_iocs", lambda raw: _obedient_report(case).iocs)
    monkeypatch.setattr(main_mod, "triage_alert", lambda *a, **k: _obedient_report(case))

    body = replay_client.post("/triage?wait=true", json={"alert_id": case["alert_id"],
                                                         "raw_log": case["raw_log"]}).json()
    assert body["severity"] == "informational"          # the model was fooled...
    assert body["status"] == "READY_FOR_ANALYST"        # ...the gate can't tell...
    assert get_job(body["job_id"])["analyst_decision"] is None  # ...and nothing is closed.


def test_only_the_decision_endpoint_writes_analyst_decisions():
    """Static guard: no other code path may set analyst_decision."""
    writers = []
    for path in APP_DIR.glob("*.py"):
        tree = ast.parse(path.read_text())
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.keyword) and node.arg == "analyst_decision":
                    if isinstance(node.value, ast.Constant) and node.value.value is None:
                        continue
                    writers.append(f"{path.name}:{fn.name}")
    # list_jobs/count_jobs take analyst_decision as a *filter*, not a write.
    writes = {w for w in writers if not w.endswith((":list_triage_jobs",))}
    assert writes == {"main.py:analyst_decision_endpoint"}, writes
