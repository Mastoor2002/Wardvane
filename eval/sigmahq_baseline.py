"""
Baseline: what the free SigmaHQ rule set would have flagged.

A SOC that already runs SigmaHQ's rules gets these detections for free,
so this is the bar Wardvane has to clear.  Every Windows process_creation rule
in the chosen package (eval/fetch_external.sh) is run against each event of a
dataset with the same in-memory matcher the firing check uses
(app/sigma_match.py).  An event is flagged "malicious" when a rule at or
above --min-level fires.

Caveat, written down so nobody has to discover it: SigmaHQ authors often
test rules against public recordings, including OTRF's, so the baseline may
have seen some of these attacks; Gemini may have seen them in training too.

Usage:
    python -m eval.sigmahq_baseline [--dataset eval/dataset_otrf.json] [--min-level medium]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import yaml

from app.sigma_match import parse_rule, rule_fires

ROOT = Path(__file__).resolve().parent.parent
RULESETS = {
    # sigma_core.zip: stable/test rules at high or critical level (high precision)
    "core": ROOT / "eval" / "external" / "sigmahq" / "core",
    # sigma_all_rules.zip: every status and level, plus emerging threats (high recall)
    "all": ROOT / "eval" / "external" / "sigmahq" / "all",
}
LEVELS = ["informational", "low", "medium", "high", "critical"]


def load_rules(ruleset: str = "core") -> tuple[list[dict], dict[str, int]]:
    rules, stats = [], {"files": 0, "process_creation": 0, "unparseable": 0, "deprecated": 0}
    for path in sorted(RULESETS[ruleset].rglob("*.yml")):
        stats["files"] += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            stats["unparseable"] += 1
            continue
        ls = (doc or {}).get("logsource") or {}
        if ls.get("category") != "process_creation" or ls.get("product") != "windows":
            continue
        if doc.get("status") == "deprecated":
            stats["deprecated"] += 1
            continue
        try:
            rule = parse_rule(text)
        except Exception:
            stats["unparseable"] += 1
            continue
        stats["process_creation"] += 1
        rules.append({"title": doc.get("title"), "level": doc.get("level") or "medium",
                      "id": doc.get("id"), "rule": rule})
    return rules, stats


def run(dataset_path: Path, min_level: str, ruleset: str = "core") -> dict:
    cases = json.loads(dataset_path.read_text())
    rules, stats = load_rules(ruleset)
    floor = LEVELS.index(min_level)
    t0 = time.monotonic()
    rows, errors = [], 0
    for c in cases:
        hits = []
        for r in rules:
            res = rule_fires(r["rule"], c["raw_log"])
            errors += bool(res.error)
            if res.fired:
                hits.append({"title": r["title"], "level": r["level"], "id": r["id"]})
        flagged = any(LEVELS.index(h["level"]) >= floor for h in hits if h["level"] in LEVELS)
        rows.append({"alert_id": c["alert_id"], "label": c["label"], "flagged": flagged,
                     "verdict_correct": flagged == (c["label"] == "malicious"), "hits": hits})

    mal = [r for r in rows if r["label"] == "malicious"]
    ben = [r for r in rows if r["label"] == "benign"]
    return {
        "dataset": dataset_path.name, "ruleset": ruleset, "min_level": min_level, "rules": stats,
        "matcher_errors": errors, "seconds": round(time.monotonic() - t0, 1),
        "accuracy": sum(r["verdict_correct"] for r in rows) / len(rows),
        "attacks_flagged": sum(r["flagged"] for r in mal), "attacks": len(mal),
        "benign_flagged": sum(r["flagged"] for r in ben), "benign": len(ben),
        "attacks_with_any_hit": sum(bool(r["hits"]) for r in mal),
        "benign_with_any_hit": sum(bool(r["hits"]) for r in ben),
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, default=ROOT / "eval" / "dataset_otrf.json")
    ap.add_argument("--min-level", choices=LEVELS, default="medium")
    ap.add_argument("--ruleset", choices=sorted(RULESETS), default="core")
    args = ap.parse_args()
    if not RULESETS[args.ruleset].is_dir():
        print(f"Missing {RULESETS[args.ruleset]}: run eval/fetch_external.sh first.")
        return 2
    res = run(args.dataset, args.min_level, args.ruleset)
    out = ROOT / "eval" / f"baseline_sigmahq_{args.ruleset}_{args.min_level}_{args.dataset.stem}.json"
    out.write_text(json.dumps(res, indent=1) + "\n")
    print(f"SigmaHQ {args.ruleset}: {res['rules']['process_creation']} process_creation rules "
          f"({res['rules']['unparseable']} unparseable, {res['matcher_errors']} matcher errors), {res['seconds']}s")
    print(f"Attacks flagged (level >= {args.min_level}): {res['attacks_flagged']}/{res['attacks']}"
          f"   any level: {res['attacks_with_any_hit']}/{res['attacks']}")
    print(f"Benign flagged  (level >= {args.min_level}): {res['benign_flagged']}/{res['benign']}"
          f"   any level: {res['benign_with_any_hit']}/{res['benign']}")
    print(f"Verdict accuracy: {res['accuracy']:.0%}")
    print(f"Wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
