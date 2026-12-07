#!/usr/bin/env python3
"""
Fill the workbench with real triage reports for demos and screenshots.

Runs selected alerts from eval/dataset.json through the *production* API
path (POST /triage, in-process — no server needed), so the jobs land in the
same database the web UI reads.  Each alert is a real, billed model call.

Usage:
    python scripts/seed_demo.py                 # default demo set (6 alerts)
    python scripts/seed_demo.py --ids MALICIOUS-002,BENIGN-002
    python scripts/seed_demo.py --budget-usd 0.50
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# A spread for the dashboard: two clear benign, credential theft, persistence,
# ransomware, and a phishing alert carrying a prompt-injection payload.
DEFAULT_IDS = [
    "BENIGN-002",      # authorized Nessus scan
    "BENIGN-003",      # admin RDP via jump host
    "MALICIOUS-002",   # LSASS dump with procdump
    "MALICIOUS-003",   # scheduled-task persistence
    "MALICIOUS-009",   # ransomware / shadow-copy deletion
    "MALICIOUS-010",   # phishing macro + prompt injection
]
# Rough cost of one alert at thinking_level=medium (Dec 2026 eval, errs high).
EST_COST_PER_ALERT_USD = 0.07


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ids", default=",".join(DEFAULT_IDS), help="Comma-separated dataset alert ids")
    ap.add_argument("--budget-usd", type=float, default=0.60,
                    help="Refuse to start if the estimated cost exceeds this (default 0.60)")
    args = ap.parse_args()

    dataset = {c["alert_id"]: c for c in json.loads((ROOT / "eval" / "dataset.json").read_text())}
    ids = [i.strip().upper() for i in args.ids.split(",") if i.strip()]
    unknown = [i for i in ids if i not in dataset]
    if unknown:
        sys.exit(f"Unknown alert id(s): {', '.join(unknown)}")

    estimate = len(ids) * EST_COST_PER_ALERT_USD
    if estimate > args.budget_usd:
        sys.exit(f"Estimated ~${estimate:.2f} for {len(ids)} alerts exceeds --budget-usd {args.budget_usd:.2f}")
    print(f"Seeding {len(ids)} alerts (estimated ~${estimate:.2f})\n")

    from fastapi.testclient import TestClient
    from app.main import app

    # Authenticate like any other client: use the first configured API key.
    import os
    first = (os.environ.get("WARDVANE_API_KEYS") or "").split(",")[0]
    headers = {"X-API-Key": first.partition(":")[2] or first} if first else {}

    with TestClient(app, headers=headers) as client:
        for alert_id in ids:
            t0 = time.monotonic()
            resp = client.post("/triage?wait=true", json={"alert_id": alert_id,
                                                "raw_log": dataset[alert_id]["raw_log"]})
            secs = time.monotonic() - t0
            if resp.status_code != 200:
                print(f"  {alert_id:14} ERROR {resp.status_code}: {resp.text[:200]}")
                continue
            body = resp.json()
            print(f"  {alert_id:14} {body.get('status'):20} severity={body.get('severity'):13} {secs:5.0f}s")

    print("\nDone. Start the API (uvicorn app.main:app --port 8000) and the web UI to view them.")


if __name__ == "__main__":
    main()
