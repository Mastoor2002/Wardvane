"""
Sigma firing check: does each generated rule detect what it claims to?

The verifier gate proves a rule parses and is well-formed; it cannot tell a
rule that detects the attack from one that detects nothing (the mutation
test's "rule meaning" group: 1/21 caught).  This runs the rules instead
(app/sigma_match.py):

  fires on source    the rule fires on the alert it was written for
  benign hits        it also fires on benign alerts from eval/dataset.json
                     (a false positive the analyst would have to tune out)
  mutants silenced   of the rules that fire, how many stop firing once the
                     mutation test breaks their meaning (negated condition,
                     invented values)

Rules come from the recorded reports (eval/fixtures/recorded/) and, with
--results, from an eval results file (run_eval stores each case's rule).

Usage:
    python -m eval.sigma_firing [--results eval/results.json] [--check]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.llm_replay import recordings
from app.sigma_match import parse_rule, rule_fires

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "eval" / "dataset.json"
OUT_JSON = ROOT / "eval" / "sigma_firing_results.json"

# Recorded rules that fire on their own alert today; --check fails if this drifts.
EXPECTED_FIRING = {"BENIGN-003", "MALICIOUS-002", "MALICIOUS-008"}

# Why the other recorded rules do not fire (checked by hand, see docs).
KNOWN_MISSES = {
    "BENIGN-002": "rule deliberately filters out this source (the authorized scanner)",
    "MALICIOUS-003": "alert stores parent_process without its path, so ParentImage|endswith '\\powershell.exe' cannot match; real Sysmon records the full path",
    "MALICIOUS-009": "alert is a summary (rename count, vss_deleted flag); the rule describes the vssadmin process event, which the alert does not contain",
    "MALICIOUS-010": "alert is an email-gateway record; the rule describes the Excel -> cmd process event, which the alert does not contain",
}


def _rules() -> list[dict]:
    from eval.verifier_mutations import build_report

    out = []
    for rec in recordings():
        report, _ = build_report(rec)
        label = "malicious" if rec.name.startswith("MALICIOUS") else "benign"
        out.append({"alert_id": rec.name, "label": label, "rule": report.sigma_rule,
                    "raw_log": rec.raw_log, "source": "recorded", "report": report})
    return out


def _rules_from_results(path: Path, dataset: dict[str, dict]) -> list[dict]:
    res = json.loads(path.read_text())
    out = []
    for r in res.get("per_case_results", []):
        if r.get("sigma_rule") and r["alert_id"] in dataset:
            out.append({"alert_id": r["alert_id"], "label": r["label"], "rule": r["sigma_rule"],
                        "raw_log": dataset[r["alert_id"]]["raw_log"], "source": path.name, "report": None})
    return out


def _mutants_silenced(items: list[dict]) -> dict[str, dict[str, int]]:
    from eval.verifier_mutations import MUTATIONS

    out = {}
    for m in MUTATIONS:
        if m.group != "rule_meaning":
            continue
        silenced = total = 0
        for it in items:
            if it["report"] is None or not it["fires_on_source"]:
                continue
            report = it["report"].model_copy(deep=True)
            m.fn(report, it["raw_log"])
            total += 1
            silenced += not rule_fires(report.sigma_rule, it["raw_log"]).fired
        out[m.name] = {"silenced": silenced, "of_firing_rules": total}
    return out


def run(results_path: Path | None = None) -> dict:
    dataset = {c["alert_id"]: c for c in json.loads(DATASET.read_text())}
    items = _rules()
    if results_path:
        items += _rules_from_results(results_path, dataset)

    rows = []
    for it in items:
        rule = parse_rule(it["rule"])
        own = rule_fires(rule, it["raw_log"])
        benign_hits = [cid for cid, c in dataset.items()
                       if cid != it["alert_id"] and c["label"] == "benign" and rule_fires(rule, c["raw_log"]).fired]
        it["fires_on_source"] = own.fired
        rows.append({
            "alert_id": it["alert_id"], "label": it["label"], "source": it["source"],
            "fires_on_source": own.fired, "unmapped_fields": own.unmapped_fields, "error": own.error,
            "benign_hits": benign_hits,
            "why_not": None if own.fired else KNOWN_MISSES.get(it["alert_id"]),
        })

    mal = [r for r in rows if r["label"] == "malicious"]
    return {
        "rules": len(rows),
        "fires_on_source": sum(r["fires_on_source"] for r in rows),
        "malicious_fires_on_source": sum(r["fires_on_source"] for r in mal),
        "malicious_rules": len(mal),
        "rules_with_benign_hits": sum(bool(r["benign_hits"]) for r in rows),
        "benign_corpus_size": sum(1 for c in dataset.values() if c["label"] == "benign"),
        "mutants_silenced": _mutants_silenced(items),
        "rows": rows,
    }


def _print(res: dict) -> None:
    print(f"{'alert':16} {'source':10} fires  benign hits   why not")
    for r in res["rows"]:
        print(f"{r['alert_id']:16} {r['source'][:10]:10} {'yes' if r['fires_on_source'] else 'no ':5}  "
              f"{len(r['benign_hits']):<12}  {(r['why_not'] or r['error'] or '')[:70]}")
    print(f"\nRules that fire on their own alert: {res['fires_on_source']}/{res['rules']} "
          f"(malicious: {res['malicious_fires_on_source']}/{res['malicious_rules']})")
    print(f"Rules that also fire on a benign alert: {res['rules_with_benign_hits']}/{res['rules']} "
          f"(benign corpus: {res['benign_corpus_size']} alerts)")
    for name, m in res["mutants_silenced"].items():
        print(f"Mutation {name:26} silences {m['silenced']}/{m['of_firing_rules']} firing rules")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", type=Path, help="also test the rules stored in an eval results file")
    ap.add_argument("--check", action="store_true", help="fail if the recorded rules' firing changes")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()

    res = run(args.results)
    _print(res)
    if not args.no_write:
        OUT_JSON.write_text(json.dumps(res, indent=2) + "\n")
    if args.check:
        firing = {r["alert_id"] for r in res["rows"] if r["source"] == "recorded" and r["fires_on_source"]}
        if firing != EXPECTED_FIRING:
            print(f"CHECK FAILED: recorded rules firing on their alert changed: {sorted(firing)}")
            return 1
        if any(r["error"] for r in res["rows"]):
            print("CHECK FAILED: the matcher could not evaluate a rule")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
