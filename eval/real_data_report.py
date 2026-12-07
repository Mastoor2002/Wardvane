"""
Compare Wardvane with baselines on the real-data set (eval/dataset_otrf.json)
and write docs/real-data-eval.md.

Inputs (all produced by other scripts, so this one makes no model calls):
    eval/dataset_otrf.json                         eval/build_otrf_dataset.py
    eval/results_otrf_*.json                       eval/run_eval.py --dataset eval/dataset_otrf.json
    eval/baseline_sigmahq_{core,all}_medium_dataset_otrf.json   eval/sigmahq_baseline.py

Usage:
    python -m eval.real_data_report --results eval/results_otrf_gemini_20261207.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATASET = ROOT / "eval" / "dataset_otrf.json"
DOC = ROOT / "docs" / "real-data-eval.md"
MALICIOUS = {"medium", "high", "critical"}


def _parent(t: str) -> str:
    return t.split(".")[0]


def _system(name: str, flags: dict[str, bool], cases: dict[str, dict], extra: dict | None = None) -> dict:
    mal = [cid for cid, c in cases.items() if c["label"] == "malicious"]
    ben = [cid for cid, c in cases.items() if c["label"] == "benign"]
    tp = sum(flags.get(cid, False) for cid in mal)
    fp = sum(flags.get(cid, False) for cid in ben)
    return {"name": name, "attacks_caught": tp, "attacks": len(mal), "false_alarms": fp, "benign": len(ben),
            "accuracy": (tp + len(ben) - fp) / len(cases), **(extra or {})}


def build(results_path: Path) -> dict:
    cases = {c["alert_id"]: c for c in json.loads(DATASET.read_text())}
    res = json.loads(results_path.read_text())
    rows = {r["alert_id"]: r for r in res["per_case_results"]}
    ok = {cid: r for cid, r in rows.items() if not r.get("error")}

    wardvane = {cid: (r.get("severity") or "").lower() in MALICIOUS for cid, r in ok.items()}
    mal_ok = [cid for cid in ok if cases[cid]["label"] == "malicious"]
    fam = sum(bool({_parent(t) for t in cases[cid]["expected_mitre_techniques"]}
                   & {_parent(t) for t in rows[cid]["mitre_detected"]}) for cid in mal_ok)
    exact = sum(bool(set(cases[cid]["expected_mitre_techniques"]) & set(rows[cid]["mitre_detected"])) for cid in mal_ok)
    firing = [rows[cid].get("sigma_fires_on_source") for cid in mal_ok if rows[cid].get("sigma_fires_on_source") is not None]
    agg = (res.get("aggregates") or {})
    agg = next(iter(agg.values())) if agg and isinstance(next(iter(agg.values())), dict) else agg
    cost = res.get("estimated_spend_usd_this_invocation") or agg.get("estimated_cost_usd")

    systems = [_system("Always \"malicious\"", {cid: True for cid in cases}, cases)]
    baselines = {}
    for ruleset in ("core", "all"):
        p = ROOT / "eval" / f"baseline_sigmahq_{ruleset}_medium_dataset_otrf.json"
        if p.exists():
            b = json.loads(p.read_text())
            baselines[ruleset] = {r["alert_id"]: r["flagged"] for r in b["rows"]}
            label = "SigmaHQ core (high/critical)" if ruleset == "core" else "SigmaHQ all rules (medium+)"
            systems.append(_system(f"{label}, {b['rules']['process_creation']} rules", baselines[ruleset], cases))
    systems.append(_system("Wardvane (Gemini, medium thinking)", wardvane, {cid: cases[cid] for cid in ok}, {
        "technique_family_correct": fam, "technique_exact_correct": exact, "of_attacks": len(mal_ok),
        "rule_fires_on_source": sum(firing), "rules_testable": len(firing),
        "gate_passed": sum(r.get("gate_passed", False) for r in ok.values()), "runs": len(ok),
        "errors": len(rows) - len(ok), "cost_usd": cost,
    }))

    overlap = {}
    if "all" in baselines:
        sig = baselines["all"]
        mal = [cid for cid in ok if cases[cid]["label"] == "malicious"]
        overlap = {
            "wardvane_only": sorted(cid for cid in mal if wardvane[cid] and not sig.get(cid)),
            "sigmahq_only": sorted(cid for cid in mal if sig.get(cid) and not wardvane[cid]),
            "both_missed": sorted(cid for cid in mal if not wardvane[cid] and not sig.get(cid)),
            "union_caught": sum(wardvane[cid] or sig.get(cid, False) for cid in mal), "attacks": len(mal),
        }
    misses = [{"alert_id": cid, "severity": rows[cid].get("severity"),
               "command": cases[cid]["raw_log"].get("CommandLine", "")[:120],
               "title": cases[cid]["description"].split(" (OTRF")[0]}
              for cid in ok if cases[cid]["label"] == "malicious" and not wardvane[cid]]
    false_alarms = [{"alert_id": cid, "severity": rows[cid].get("severity"),
                     "command": cases[cid]["raw_log"].get("CommandLine", "")[:120]}
                    for cid in ok if cases[cid]["label"] == "benign" and wardvane[cid]]
    return {"results_file": results_path.name, "systems": systems, "overlap": overlap,
            "wardvane_misses": misses, "wardvane_false_alarms": false_alarms}


def _pct(a: int, b: int) -> str:
    return f"{a}/{b}" if b else "n/a"


def markdown(rep: dict) -> str:
    a = rep["systems"][-1]
    lines = [
        "# Real-data evaluation",
        "",
        "Wardvane and three baselines on 60 real Windows process-creation events: 30 attacks and 30",
        "background events from the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)",
        "atomic recordings (MIT license). Built by `eval/build_otrf_dataset.py`; every label was",
        "also read by hand (see *How the labels were made*).",
        "",
        "| System | Attacks caught | False alarms on benign | Accuracy |",
        "|---|---|---|---|",
    ]
    for x in rep["systems"]:
        lines.append(f"| {x['name']} | {_pct(x['attacks_caught'], x['attacks'])} | "
                     f"{_pct(x['false_alarms'], x['benign'])} | {x['accuracy']:.0%} |")
    lines += [
        "",
        f"Wardvane only: ATT&CK technique family right on {_pct(a['technique_family_correct'], a['of_attacks'])} attacks "
        f"(exact technique {_pct(a['technique_exact_correct'], a['of_attacks'])}); its generated Sigma rule fires on "
        f"the event it was written for in {_pct(a['rule_fires_on_source'], a['rules_testable'])} attacks; "
        f"verifier gate passed {_pct(a['gate_passed'], a['runs'])}; {a['errors']} errors; "
        f"cost ${a['cost_usd']:.2f}." if a.get("cost_usd") is not None else "",
        "",
    ]
    o = rep["overlap"]
    if o:
        lines += [
            "## Wardvane next to SigmaHQ, not instead of it",
            "",
            f"Together they catch **{o['union_caught']}/{o['attacks']}** attacks.",
            "",
            f"- Caught by Wardvane, missed by every SigmaHQ rule: {', '.join(o['wardvane_only']) or 'none'}",
            f"- Caught by SigmaHQ, missed by Wardvane: {', '.join(o['sigmahq_only']) or 'none'}",
            f"- Missed by both: {', '.join(o['both_missed']) or 'none'}",
            "",
        ]
    if rep["wardvane_misses"]:
        lines += ["## Attacks Wardvane called benign", "", "| Alert | Severity | Simulation | Command line |", "|---|---|---|---|"]
        for m in rep["wardvane_misses"]:
            cmd = m["command"].replace("|", "\\|")
            lines.append(f"| {m['alert_id']} | {m['severity']} | {m['title']} | `{cmd}` |")
        lines.append("")
    if rep["wardvane_false_alarms"]:
        lines += ["## Benign events Wardvane flagged", "", "| Alert | Severity | Command line |", "|---|---|---|"]
        for m in rep["wardvane_false_alarms"]:
            cmd = m["command"].replace("|", "\\|")
            lines.append(f"| {m['alert_id']} | {m['severity']} | `{cmd}` |")
        lines.append("")
    lines += [
        "## How the labels were made",
        "",
        "- **Attacks.** Each OTRF recording's metadata lists the commands the operator typed",
        "  (`adversary_view`). The attack event is the Sysmon EventID 1 whose command line covers at",
        "  least 60% of one command's distinctive tokens; its technique is the recording's ATT&CK mapping.",
        "  38 of 113 recordings yield one. Most of the rest are Empire/Covenant actions that run inside",
        "  the implant and start no process, so process-creation logs genuinely do not show them. A",
        "  fixed-seed sample of 30, one per technique first (29 techniques).",
        "- **Benign.** Process events from the same recordings outside the attack: not in the attack's",
        "  process tree or the operator's logon session, not started under a remote-execution host",
        "  (PsExec, WinRM, WMI), sharing no distinctive token with an operator command. Deduplicated,",
        "  then a fixed-seed sample of 30. One event was removed by hand after reading it (a .NET",
        "  compile under the Exchange web worker in the ProxyLogon recording: likely the webshell).",
        "- **Hand check.** All 60 events were read; three \"benign\" events the first rules let through",
        "  (PsExec's service, a child of the attacker's `reg.exe`, a WinRM session) led to the",
        "  remote-execution and tool-child rules above.",
        "- **Masking.** Atomic Red Team writes its own name and ATT&CK ids into paths; real attackers do",
        "  not, so both are masked in what the model sees.",
        "",
        "## Caveats",
        "",
        "- **The benign set is easy.** It is the machine's own background noise (services, search,",
        "  Edge, Office). Not one SigmaHQ rule fires on it. The hard benign cases in a real SOC are",
        "  admin activity that looks like an attack; this set does not measure those.",
        "- **One event per attack, process creation only.** A real alert often carries more context;",
        "  attacks visible only in other event types are not in the set.",
        "- **Both sides may have seen the data.** SigmaHQ rules are often tested on public recordings;",
        "  Gemini may have seen OTRF and Atomic Red Team in training. Lab names (`theshire.local`,",
        "  `MORDORDC`) appear in benign and attack events alike, so recognising the lab is no shortcut.",
        "- **Small sample.** 30 + 30 events: one more or one fewer catch moves a rate by about 3 points.",
        "",
        "Reproduce: `eval/fetch_external.sh`, `python -m eval.build_otrf_dataset`,",
        "`python -m eval.sigmahq_baseline --ruleset core` and `--ruleset all`,",
        "`python -m eval.run_eval --dataset eval/dataset_otrf.json --levels medium --budget-usd 5`,",
        f"then `python -m eval.real_data_report --results eval/{rep['results_file']}`.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", type=Path, required=True)
    args = ap.parse_args()
    rep = build(args.results)
    DOC.write_text(markdown(rep))
    (ROOT / "eval" / "real_data_report.json").write_text(json.dumps(rep, indent=1) + "\n")
    for x in rep["systems"]:
        print(f"{x['name']:52} attacks {_pct(x['attacks_caught'], x['attacks']):6} "
              f"false alarms {_pct(x['false_alarms'], x['benign']):6} accuracy {x['accuracy']:.0%}")
    if rep["overlap"]:
        o = rep["overlap"]
        print(f"\nWardvane + SigmaHQ all together: {o['union_caught']}/{o['attacks']}  "
              f"Wardvane-only {o['wardvane_only']}  SigmaHQ-only {o['sigmahq_only']}  both missed {o['both_missed']}")
    print(f"Wrote {DOC.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
