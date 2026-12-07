"""Real-data eval: the committed OTRF dataset, its builder's helpers, and the report."""
from __future__ import annotations

import json
import re
from pathlib import Path

from eval.build_otrf_dataset import _operator_commands, _tokens
from eval.run_eval import validate_dataset_schema

ROOT = Path(__file__).resolve().parent.parent
DATASET = json.loads((ROOT / "eval" / "dataset_otrf.json").read_text())


def test_dataset_is_valid_and_balanced():
    assert validate_dataset_schema(DATASET) == []
    labels = [c["label"] for c in DATASET]
    assert labels.count("malicious") == 30 and labels.count("benign") == 30
    assert len({c["alert_id"] for c in DATASET}) == len(DATASET)
    assert all(c["provenance"]["recording"].endswith(".zip") for c in DATASET)


def test_attacks_have_a_technique_and_a_command_line():
    for c in DATASET:
        if c["label"] == "malicious":
            assert c["expected_mitre_techniques"]
            assert c["raw_log"].get("CommandLine") and c["provenance"]["matched_command"]


def test_test_framework_giveaways_are_masked():
    blob = json.dumps([c["raw_log"] for c in DATASET])
    assert not re.search(r"(?i)atomic[\s_-]?red[\s_-]?team", blob)
    assert not re.search(r"\bT1\d{3}(\.\d{3})?\b", blob)


def test_only_process_creation_events():
    assert {c["raw_log"]["EventID"] for c in DATASET} == {1}


def test_operator_command_parsing():
    meta = {"simulation": {"adversary_view": "\n".join([
        r"C:\Users\Administrator>ntdsutil \"ac i ntds\" ifm q q",
        "meterpreter > execute -f auditpol.exe -H -a '/set /user:pedro /success:disable'",
        "(Empire: AGENT) > shell net user /domain",
        "[*] Started HTTPS reverse handler",
        "# a comment",
        "Transfer complete.",
    ])}}
    cmds = dict(_operator_commands(meta))
    assert any("ntdsutil" in c for c in cmds)
    assert any(c.startswith("auditpol.exe") and "/set" in c for c in cmds)
    assert "net user /domain" in cmds and cmds["net user /domain"] is True
    assert cmds.get("Transfer complete.") is False          # bare line: needs 2 shared tokens
    assert not any("reverse handler" in c for c in cmds)     # tool output skipped


def test_tokens_ignore_common_words():
    assert "powershell.exe" not in _tokens("powershell.exe -noprofile Invoke-Mimikatz")
    assert "invoke-mimikatz" in _tokens("powershell.exe -noprofile Invoke-Mimikatz")


def test_report_compares_systems(tmp_path, monkeypatch):
    import eval.real_data_report as rpt

    # Fake Wardvane results: catches every attack except the first, one false alarm.
    rows = []
    mal = [c for c in DATASET if c["label"] == "malicious"]
    ben = [c for c in DATASET if c["label"] == "benign"]
    for i, c in enumerate(mal):
        rows.append({"alert_id": c["alert_id"], "label": "malicious", "severity": "informational" if i == 0 else "high",
                     "mitre_detected": c["expected_mitre_techniques"], "gate_passed": True,
                     "sigma_fires_on_source": True, "error": None})
    for i, c in enumerate(ben):
        rows.append({"alert_id": c["alert_id"], "label": "benign", "severity": "medium" if i == 0 else "informational",
                     "mitre_detected": [], "gate_passed": True, "sigma_fires_on_source": None, "error": None})
    results = tmp_path / "results.json"
    results.write_text(json.dumps({"per_case_results": rows, "aggregates": {"medium": {"estimated_cost_usd": 1.0}}}))
    monkeypatch.setattr(rpt, "DOC", tmp_path / "doc.md")

    rep = rpt.build(results)
    wardvane = rep["systems"][-1]
    assert (wardvane["attacks_caught"], wardvane["false_alarms"]) == (29, 1)
    assert wardvane["technique_exact_correct"] == 30                # scored on every attack, whatever the verdict
    assert rep["systems"][0]["accuracy"] == 0.5                  # always-malicious baseline
    assert [m["alert_id"] for m in rep["wardvane_misses"]] == [mal[0]["alert_id"]]
    assert "| Wardvane" in rpt.markdown(rep)
