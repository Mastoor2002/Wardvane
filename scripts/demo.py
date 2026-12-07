#!/usr/bin/env python3
"""
No-key demo: run the real Wardvane pipeline on recorded alerts.

The two model calls are replayed from real Gemini output saved in
eval/fixtures/recorded/ (LLM_PROVIDER=replay).  Everything else is the
production code path: POST /triage -> sanitizer -> IOC stage -> enrichment
(offline) -> triage -> Sigma rendering -> verifier gate -> database.

No API key, no network, no cost.  Uses a throwaway SQLite database unless
--db is given, so it never touches your real wardvane.db.

Usage:
    python scripts/demo.py            # print a results table
    python scripts/demo.py --check    # same, exit 1 on any unexpected result (CI)
    python scripts/demo.py --db sqlite:///demo.db   # keep the jobs for the web UI

To click through the same reports in the workbench:
    docker compose -f docker-compose.demo.yml up --build
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MALICIOUS_SEVERITIES = {"medium", "high", "critical"}  # same rule as eval/run_eval.py


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit 1 if any result is unexpected")
    ap.add_argument("--db", help="SQLAlchemy URL to store the jobs in (default: a temporary SQLite file)")
    args = ap.parse_args()

    tmp = None
    if args.db:
        os.environ["DATABASE_URL"] = args.db
    else:
        tmp = tempfile.TemporaryDirectory()
        os.environ["DATABASE_URL"] = f"sqlite:///{Path(tmp.name) / 'demo.db'}"
    os.environ["LLM_PROVIDER"] = "replay"
    os.environ["WARDVANE_AUTH"] = "off"        # in-process only; nothing listens on a port
    os.environ["WARDVANE_WORKERS"] = "0"
    os.environ["VT_API_KEY"] = ""           # enrichment runs in offline mode
    os.environ["ABUSEIPDB_API_KEY"] = ""

    from fastapi.testclient import TestClient

    from app.llm_replay import recordings
    from app.main import app

    labels = {c["alert_id"]: c["label"] for c in json.loads((ROOT / "eval" / "dataset.json").read_text())}
    problems: list[str] = []

    print(f"{'alert':15} {'expected':10} {'verdict':10} {'severity':14} {'gate':20} sigma rule")
    print("-" * 110)
    with TestClient(app) as client:
        for rec in recordings():
            resp = client.post("/triage?wait=true", json={"alert_id": rec.name, "raw_log": rec.raw_log})
            if resp.status_code != 200:
                problems.append(f"{rec.name}: HTTP {resp.status_code} {resp.text[:200]}")
                print(f"{rec.name:15} ERROR {resp.status_code}")
                continue
            body = resp.json()
            verdict = "malicious" if body["severity"] in MALICIOUS_SEVERITIES else "benign"
            expected = labels.get(rec.name, "?")
            title = (body.get("sigma_spec") or {}).get("title", "")
            print(f"{rec.name:15} {expected:10} {verdict:10} {body['severity']:14} {body['status']:20} {title[:45]}")
            if body["status"] != "READY_FOR_ANALYST":
                problems.append(f"{rec.name}: gate status {body['status']} {body.get('verification_errors')}")
            if expected != "?" and verdict != expected:
                problems.append(f"{rec.name}: verdict {verdict}, labelled {expected}")
            if body.get("analyst_decision"):
                problems.append(f"{rec.name}: pipeline set an analyst decision on its own")

        if args.check:
            # An alert without a recording must fail loudly, not invent a report.
            resp = client.post("/triage?wait=true", json={"alert_id": "UNRECORDED", "raw_log": {"note": "not recorded"}})
            if resp.status_code != 500 or "Replay mode only has recorded" not in resp.text:
                problems.append(f"unrecorded alert: expected a clear replay error, got HTTP {resp.status_code}")

    print("-" * 110)
    print(f"{len(recordings())} recorded alerts replayed through the real pipeline (no model calls, $0).")
    if problems:
        print("\nUNEXPECTED:")
        for p in problems:
            print(f"  - {p}")
    if tmp:
        tmp.cleanup()
    return 1 if (args.check and problems) else 0


if __name__ == "__main__":
    sys.exit(main())
