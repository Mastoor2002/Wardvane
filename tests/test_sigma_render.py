"""Tests for deterministic Sigma rendering from structured model output."""
from __future__ import annotations

import yaml

from app.schemas import (
    MITRETechnique,
    SigmaFieldMatch,
    SigmaLogsource,
    SigmaRuleSpec,
    SigmaSelection,
    TriageDraft,
)
from app.sigma_render import render_sigma
from app.verifier import verify_sigma_rule


def _spec(**over) -> SigmaRuleSpec:
    base = dict(
        title="Credential Dumping via LSASS Access | status: experimental; logsource: x",
        description="Detects procdump targeting lsass.",
        status="experimental",
        level="critical",
        logsource=SigmaLogsource(category="process_creation", product="windows"),
        selections=[
            SigmaSelection(name="selection", matches=[
                SigmaFieldMatch(field="Image", modifier="endswith", values=["\\procdump.exe"]),
                SigmaFieldMatch(field="CommandLine", modifier="contains", values=["lsass", "-ma"]),
            ]),
            SigmaSelection(name="filter_legit", matches=[
                SigmaFieldMatch(field="ParentImage", modifier="endswith", values=["\\svchost.exe"]),
            ]),
        ],
        condition="selection and not filter_legit",
        falsepositives=["Admin troubleshooting"],
    )
    base.update(over)
    return SigmaRuleSpec(**base)


_T = [MITRETechnique(technique_id="T1003.001", technique_name="LSASS Memory",
                     tactic="Credential Access", confidence=0.9)]


class TestRenderSigma:
    def test_rendered_rule_passes_pysigma(self):
        text = render_sigma(_spec(), _T)
        ok, errors = verify_sigma_rule(text)
        assert ok, errors

    def test_block_style_multiline(self):
        text = render_sigma(_spec(), _T)
        assert text.count("\n") > 10
        assert "{" not in text

    def test_separator_chars_in_title_are_safe(self):
        # The Dec 2026 failures: titles like "X | status: experimental | ..." on one line.
        parsed = yaml.safe_load(render_sigma(_spec(), _T))
        assert parsed["title"].startswith("Credential Dumping via LSASS Access | status")
        assert parsed["status"] == "experimental"

    def test_detection_structure(self):
        det = yaml.safe_load(render_sigma(_spec(), _T))["detection"]
        assert det["selection"]["Image|endswith"] == "\\procdump.exe"
        assert det["selection"]["CommandLine|contains"] == ["lsass", "-ma"]
        assert det["condition"] == "selection and not filter_legit"

    def test_attack_tags_from_mitre(self):
        rule = yaml.safe_load(render_sigma(_spec(), _T + [
            MITRETechnique(technique_id="not-an-id", technique_name="x", tactic="y", confidence=0.1)
        ]))
        assert rule["tags"] == ["attack.t1003.001"]

    def test_stable_rule_id(self):
        a = yaml.safe_load(render_sigma(_spec(), _T))["id"]
        b = yaml.safe_load(render_sigma(_spec(), _T))["id"]
        assert a == b

    def test_numeric_values_become_ints(self):
        spec = _spec(selections=[SigmaSelection(name="selection", matches=[
            SigmaFieldMatch(field="EventID", values=["4624"]),
            SigmaFieldMatch(field="LogonType", values=["10"]),
        ])], condition="selection")
        det = yaml.safe_load(render_sigma(spec))["detection"]
        assert det["selection"] == {"EventID": 4624, "LogonType": 10}
        assert verify_sigma_rule(render_sigma(spec))[0]

    def test_messy_selection_names_sanitised_in_condition(self):
        spec = _spec(selections=[
            SigmaSelection(name="Selection-Main", matches=[
                SigmaFieldMatch(field="Image", modifier="endswith", values=["\\mshta.exe"])]),
            SigmaSelection(name="Filter Legit", matches=[
                SigmaFieldMatch(field="ParentImage", values=["C:\\Windows\\explorer.exe"])]),
        ], condition="Selection-Main and not Filter Legit")
        text = render_sigma(spec)
        det = yaml.safe_load(text)["detection"]
        assert set(det) == {"selection_main", "filter_legit", "condition"}
        assert det["condition"] == "selection_main and not filter_legit"
        assert verify_sigma_rule(text)[0]

    def test_duplicate_field_values_merged(self):
        spec = _spec(selections=[SigmaSelection(name="selection", matches=[
            SigmaFieldMatch(field="Image", modifier="endswith", values=["\\a.exe"]),
            SigmaFieldMatch(field="Image", modifier="endswith", values=["\\b.exe", "\\a.exe"]),
        ])], condition="selection")
        det = yaml.safe_load(render_sigma(spec))["detection"]
        assert det["selection"]["Image|endswith"] == ["\\a.exe", "\\b.exe"]

    def test_bad_condition_still_fails_verifier(self):
        # Rendering never hides a logically broken rule: pySigma rejects it.
        spec = _spec(condition="selection and not does_not_exist")
        ok, errors = verify_sigma_rule(render_sigma(spec))
        assert not ok

    def test_one_of_condition_supported(self):
        spec = _spec(condition="1 of selection* and not filter_legit")
        assert verify_sigma_rule(render_sigma(spec))[0]


class TestPipelineUsesStructuredSigma:
    def test_triage_alert_renders_yaml(self, monkeypatch):
        import json
        from unittest.mock import MagicMock

        from app import triage_agent
        from app.schemas import ExtractedIOCs

        draft = {
            "severity": "critical", "summary": "s", "kill_chain_stage": "Actions on Objectives",
            "mitre_techniques": [t.model_dump() for t in _T],
            "citations": [], "recommended_action": "isolate",
            "sigma": json.loads(_spec().model_dump_json()),
        }
        resp = MagicMock(text=json.dumps(draft), usage_metadata=None)
        client = MagicMock()
        client.models.generate_content.return_value = resp
        monkeypatch.setenv("LLM_PROVIDER", "gemini")
        monkeypatch.setattr(triage_agent, "_get_client", lambda: client)

        report = triage_agent.triage_alert({"a": "b"}, ExtractedIOCs(), None, "M-2")
        cfg = client.models.generate_content.call_args.kwargs["config"]
        assert cfg.response_schema is TriageDraft
        assert report.alert_id == "M-2"
        assert report.sigma_spec is not None
        assert verify_sigma_rule(report.sigma_rule)[0]
        assert "attack.t1003.001" in report.sigma_rule
