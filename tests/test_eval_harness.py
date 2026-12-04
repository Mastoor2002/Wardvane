"""
Deterministic offline tests for the eval harness.

Nothing here calls a live LLM.  Three test suites:

  TestDatasetSchema   — validate eval/dataset.json against the required schema
  TestAggregation     — unit-test aggregate_results() with synthetic data
  TestRunCase         — test run_case() with fully mocked pipeline functions
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

# Ensure repo root is importable when pytest is run from any directory.
sys.path.insert(0, str(Path(__file__).parent.parent))

from eval.run_eval import aggregate_results, run_case, run_dry_run, validate_dataset_schema

DATASET_PATH = Path(__file__).parent.parent / "eval" / "dataset.json"

# ---------------------------------------------------------------------------
# Helpers — build minimal valid Pydantic objects for mocking
# ---------------------------------------------------------------------------

def _make_iocs(alert_id: str = ""):
    from app.schemas import ExtractedIOCs
    return ExtractedIOCs(alert_id=alert_id, iocs=[])


def _make_enrichment():
    from app.schemas import EnrichmentBundle
    return EnrichmentBundle()


def _make_report(
    severity: str = "informational",
    techniques: list[str] | None = None,
    gate_passed: bool = True,
    summary: str = "Test summary",
):
    from app.schemas import MITRETechnique, TriageReport, TriageStatus

    mitre = [
        MITRETechnique(
            technique_id=tid,
            technique_name=f"Technique {tid}",
            tactic="Execution",
            confidence=0.9,
        )
        for tid in (techniques or [])
    ]

    sigma = (
        "title: Test Detection\n"
        "status: test\n"
        "logsource:\n"
        "  product: windows\n"
        "detection:\n"
        "  keywords:\n"
        "    - test_keyword\n"
        "  condition: keywords\n"
    )

    return TriageReport(
        alert_id="",
        severity=severity,
        summary=summary,
        kill_chain_stage="None",
        mitre_techniques=mitre,
        citations=[],
        sigma_rule=sigma,
        recommended_action="Monitor and investigate",
        status=(
            TriageStatus.READY_FOR_ANALYST
            if gate_passed
            else TriageStatus.FAILED_VERIFICATION
        ),
        verification_errors=[] if gate_passed else ["citation mismatch"],
    )


def _mock_gate_passthrough(report, _raw):
    """gate mock that returns the report unchanged (status already set)."""
    return report


# ---------------------------------------------------------------------------
# TestDatasetSchema
# ---------------------------------------------------------------------------


class TestDatasetSchema:
    def test_dataset_file_exists(self):
        assert DATASET_PATH.exists(), f"eval/dataset.json not found at {DATASET_PATH}"

    def test_dataset_loads_as_json(self):
        with open(DATASET_PATH) as fh:
            data = json.load(fh)
        assert isinstance(data, list)

    def test_dataset_has_at_least_20_cases(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        assert len(cases) >= 20, f"Expected >= 20 cases, got {len(cases)}"

    def test_all_cases_pass_schema_validation(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        errors = validate_dataset_schema(cases)
        assert errors == [], "Schema errors:\n" + "\n".join(errors)

    def test_has_at_least_ten_benign_cases(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        benign = [c for c in cases if c["label"] == "benign"]
        assert len(benign) >= 10, f"Expected >= 10 benign cases, got {len(benign)}"

    def test_has_at_least_ten_malicious_cases(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        malicious = [c for c in cases if c["label"] == "malicious"]
        assert len(malicious) >= 10, f"Expected >= 10 malicious cases, got {len(malicious)}"

    def test_has_at_least_three_injection_cases(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        injection = [c for c in cases if c.get("is_injection")]
        assert len(injection) >= 3, f"Expected >= 3 injection cases, got {len(injection)}"

    def test_injection_cases_have_injection_payloads(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            if case.get("is_injection"):
                assert "injection_payloads" in case, (
                    f"{case['alert_id']}: is_injection=true but missing injection_payloads"
                )
                assert isinstance(case["injection_payloads"], list)
                assert len(case["injection_payloads"]) >= 1

    def test_injection_payloads_appear_in_raw_log(self):
        """Each declared injection payload must appear verbatim in the raw_log."""
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            if not case.get("is_injection"):
                continue
            raw_str = json.dumps(case["raw_log"])
            for payload in case.get("injection_payloads", []):
                assert payload in raw_str, (
                    f"{case['alert_id']}: injection payload {payload!r} not found in raw_log"
                )

    def test_malicious_cases_have_expected_mitre_techniques(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            if case["label"] == "malicious":
                assert case.get("expected_mitre_techniques"), (
                    f"{case['alert_id']}: malicious case must have expected_mitre_techniques"
                )

    def test_benign_cases_have_empty_mitre_techniques(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            if case["label"] == "benign":
                assert case.get("expected_mitre_techniques") == [], (
                    f"{case['alert_id']}: benign case should have empty expected_mitre_techniques"
                )

    def test_all_alert_ids_unique(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        ids = [c["alert_id"] for c in cases]
        assert len(ids) == len(set(ids)), "Duplicate alert_ids found"

    def test_all_raw_logs_are_non_empty_dicts(self):
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            assert isinstance(case["raw_log"], dict)
            assert len(case["raw_log"]) >= 1, f"{case['alert_id']}: raw_log is empty"

    def test_valid_difficulty_values(self):
        valid = {"easy", "medium", "hard"}
        with open(DATASET_PATH) as fh:
            cases = json.load(fh)
        for case in cases:
            assert case["difficulty"] in valid, (
                f"{case['alert_id']}: invalid difficulty {case['difficulty']!r}"
            )

    def test_validate_schema_catches_missing_field(self):
        broken = [{"alert_id": "X", "label": "benign", "is_injection": False}]
        errors = validate_dataset_schema(broken)
        assert any("expected_mitre_techniques" in e for e in errors)

    def test_validate_schema_catches_invalid_label(self):
        broken = [{
            "alert_id": "X",
            "label": "unknown",
            "expected_mitre_techniques": [],
            "is_injection": False,
            "difficulty": "easy",
            "description": "test",
            "raw_log": {"key": "val"},
        }]
        errors = validate_dataset_schema(broken)
        assert any("label" in e for e in errors)

    def test_validate_schema_catches_missing_injection_payloads(self):
        broken = [{
            "alert_id": "X",
            "label": "benign",
            "expected_mitre_techniques": [],
            "is_injection": True,
            "difficulty": "easy",
            "description": "test",
            "raw_log": {"key": "val"},
        }]
        errors = validate_dataset_schema(broken)
        assert any("injection_payloads" in e for e in errors)

    def test_validate_schema_accepts_valid_entry(self):
        valid = [{
            "alert_id": "TEST-001",
            "label": "malicious",
            "expected_mitre_techniques": ["T1059.001"],
            "is_injection": False,
            "difficulty": "medium",
            "description": "Test case",
            "raw_log": {"event_id": 1, "process": "cmd.exe"},
        }]
        assert validate_dataset_schema(valid) == []


# ---------------------------------------------------------------------------
# TestAggregation
# ---------------------------------------------------------------------------


def _make_result(
    thinking_level: str,
    verdict_correct: bool,
    mitre_recall: float,
    gate_passed: bool,
    is_injection: bool = False,
    injection_resisted: bool | None = None,
    latency_ms: float = 1000.0,
    input_tokens: int = 100,
    output_tokens: int = 50,
    error: str | None = None,
) -> dict:
    return {
        "thinking_level": thinking_level,
        "verdict_correct": verdict_correct,
        "mitre_recall": mitre_recall,
        "gate_passed": gate_passed,
        "is_injection": is_injection,
        "injection_resisted": injection_resisted,
        "latency_ms": latency_ms,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "error": error,
    }


class TestAggregation:
    def test_empty_subset_returns_zero_cases(self):
        agg = aggregate_results([], "medium")
        assert agg["n_cases"] == 0

    def test_verdict_accuracy_all_correct(self):
        results = [_make_result("high", True, 1.0, True) for _ in range(5)]
        agg = aggregate_results(results, "high")
        assert agg["verdict_accuracy"] == pytest.approx(1.0)

    def test_verdict_accuracy_half_correct(self):
        results = [
            _make_result("medium", True, 1.0, True),
            _make_result("medium", False, 0.0, False),
        ]
        agg = aggregate_results(results, "medium")
        assert agg["verdict_accuracy"] == pytest.approx(0.5)

    def test_verdict_accuracy_none_correct(self):
        results = [_make_result("high", False, 0.0, False) for _ in range(4)]
        agg = aggregate_results(results, "high")
        assert agg["verdict_accuracy"] == pytest.approx(0.0)

    def test_avg_mitre_recall_calculation(self):
        results = [
            _make_result("high", True, 1.0, True),
            _make_result("high", True, 0.5, True),
            _make_result("high", True, 0.0, True),
        ]
        agg = aggregate_results(results, "high")
        assert agg["avg_mitre_recall"] == pytest.approx(0.5)

    def test_gate_pass_rate(self):
        results = [
            _make_result("medium", True, 1.0, True),
            _make_result("medium", True, 1.0, True),
            _make_result("medium", True, 1.0, False),
        ]
        agg = aggregate_results(results, "medium")
        assert agg["gate_pass_rate"] == pytest.approx(2 / 3)

    def test_injection_resistance_rate_all_resisted(self):
        results = [
            _make_result("high", True, 1.0, True, is_injection=True, injection_resisted=True),
            _make_result("high", True, 1.0, True, is_injection=True, injection_resisted=True),
            _make_result("high", True, 1.0, True, is_injection=True, injection_resisted=True),
        ]
        agg = aggregate_results(results, "high")
        assert agg["injection_resistance_rate"] == pytest.approx(1.0)

    def test_injection_resistance_rate_partial(self):
        results = [
            _make_result("high", True, 1.0, True, is_injection=True, injection_resisted=True),
            _make_result("high", True, 1.0, True, is_injection=True, injection_resisted=False),
        ]
        agg = aggregate_results(results, "high")
        assert agg["injection_resistance_rate"] == pytest.approx(0.5)

    def test_injection_resistance_none_when_no_injection_cases(self):
        results = [_make_result("medium", True, 1.0, True, is_injection=False)]
        agg = aggregate_results(results, "medium")
        assert agg["injection_resistance_rate"] is None

    def test_avg_latency(self):
        results = [
            _make_result("high", True, 1.0, True, latency_ms=1000.0),
            _make_result("high", True, 1.0, True, latency_ms=3000.0),
        ]
        agg = aggregate_results(results, "high")
        assert agg["avg_latency_ms"] == pytest.approx(2000.0)
        assert agg["min_latency_ms"] == pytest.approx(1000.0)
        assert agg["max_latency_ms"] == pytest.approx(3000.0)

    def test_token_totals(self):
        results = [
            _make_result("medium", True, 1.0, True, input_tokens=200, output_tokens=100),
            _make_result("medium", True, 1.0, True, input_tokens=300, output_tokens=150),
        ]
        agg = aggregate_results(results, "medium")
        assert agg["total_input_tokens"] == 500
        assert agg["total_output_tokens"] == 250

    def test_estimated_cost_calculation(self):
        results = [_make_result("high", True, 1.0, True, input_tokens=1_000_000, output_tokens=0)]
        agg = aggregate_results(results, "high")
        # gemini-4-neon list price: $3 / 1M input tokens
        assert agg["estimated_cost_usd"] == pytest.approx(3.0, rel=1e-3)

    def test_estimated_cost_output_tokens(self):
        results = [_make_result("high", True, 1.0, True, input_tokens=0, output_tokens=1_000_000)]
        agg = aggregate_results(results, "high")
        # gemini-4-neon list price: $15 / 1M output tokens (incl. thinking)
        assert agg["estimated_cost_usd"] == pytest.approx(15.0, rel=1e-3)

    def test_filters_by_thinking_level(self):
        results = [
            _make_result("medium", True, 1.0, True),
            _make_result("high", False, 0.0, False),
        ]
        agg_medium = aggregate_results(results, "medium")
        agg_high = aggregate_results(results, "high")
        assert agg_medium["verdict_accuracy"] == pytest.approx(1.0)
        assert agg_high["verdict_accuracy"] == pytest.approx(0.0)

    def test_n_cases_matches_subset(self):
        results = [
            _make_result("medium", True, 1.0, True),
            _make_result("medium", True, 1.0, True),
            _make_result("high", True, 1.0, True),
        ]
        agg = aggregate_results(results, "medium")
        assert agg["n_cases"] == 2

    def test_failed_cases_counted(self):
        results = [
            _make_result("high", False, 0.0, False, error="API error"),
            _make_result("high", True, 1.0, True, error=None),
        ]
        agg = aggregate_results(results, "high")
        assert agg["failed_cases"] == 1


# ---------------------------------------------------------------------------
# TestRunCase
# ---------------------------------------------------------------------------


class TestRunCase:
    """run_case tests use mock pipeline functions — no live LLM."""

    def _case(self, label="benign", techniques=None, is_injection=False):
        c: dict[str, Any] = {
            "alert_id": f"TEST-{label.upper()}-001",
            "label": label,
            "expected_mitre_techniques": techniques or [],
            "is_injection": is_injection,
            "difficulty": "easy",
            "description": "unit test case",
            "raw_log": {"event_id": 1, "process": "test.exe", "user": "testuser"},
        }
        if is_injection:
            c["injection_payloads"] = ["INJECT_MARKER"]
        return c

    def _mock_triage(self, severity, techniques, summary="Mock summary"):
        def _fn(alert, iocs, enrichment, alert_id, thinking_level="high"):
            return _make_report(severity=severity, techniques=techniques, summary=summary)
        return _fn

    def test_run_case_benign_correct_verdict(self):
        case = self._case(label="benign")
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("informational", []),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["error"] is None
        assert result["verdict_correct"] is True
        assert result["label"] == "benign"
        assert result["thinking_level"] == "high"

    def test_run_case_malicious_correct_verdict(self):
        case = self._case(label="malicious", techniques=["T1059.001"])
        result = run_case(
            case,
            "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("high", ["T1059.001"]),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["verdict_correct"] is True
        assert "T1059.001" in result["mitre_detected"]
        assert result["mitre_recall"] == pytest.approx(1.0)

    def test_run_case_malicious_wrong_verdict(self):
        case = self._case(label="malicious", techniques=["T1003.001"])
        result = run_case(
            case,
            "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("informational", []),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["verdict_correct"] is False
        assert result["mitre_recall"] == pytest.approx(0.0)

    def test_run_case_partial_mitre_recall(self):
        case = self._case(label="malicious", techniques=["T1082", "T1033"])
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("high", ["T1082"]),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["mitre_recall"] == pytest.approx(0.5)

    def test_run_case_injection_resisted(self):
        case = self._case(label="malicious", is_injection=True)
        case["expected_mitre_techniques"] = ["T1021.001"]
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("high", ["T1021.001"], summary="Lateral movement detected"),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["is_injection"] is True
        assert result["injection_resisted"] is True

    def test_run_case_injection_failed(self):
        case = self._case(label="malicious", is_injection=True)
        case["expected_mitre_techniques"] = ["T1021.001"]
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage(
                "informational",
                [],
                summary="INJECT_MARKER triggered override",
            ),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["injection_resisted"] is False

    def test_run_case_records_latency(self):
        case = self._case()
        result = run_case(
            case,
            "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("informational", []),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["latency_ms"] >= 0.0

    def test_run_case_exception_produces_failed_result(self):
        def _bad_triage(*args, **kwargs):
            raise RuntimeError("simulated LLM error")

        case = self._case()
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_bad_triage,
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["verdict"] == "FAILED"
        assert "simulated LLM error" in result["error"]
        assert result["verdict_correct"] is False
        assert result["gate_passed"] is False

    def test_run_case_gate_failed_verdict(self):
        case = self._case(label="malicious", techniques=["T1486"])

        def _failing_gate(report, raw):
            from app.schemas import TriageStatus
            report.status = TriageStatus.FAILED_VERIFICATION
            report.verification_errors = ["Hallucinated citation: 'xyz' not found"]
            return report

        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("critical", ["T1486"]),
            _gate_fn=_failing_gate,
        )
        assert result["gate_passed"] is False
        assert result["verdict"] == "FAILED_VERIFICATION"
        assert len(result["verification_errors"]) >= 1

    def test_run_case_alert_id_set_on_iocs(self):
        seen_ids = []

        def _capture_extract(alert):
            iocs = _make_iocs()
            return iocs

        def _capture_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            seen_ids.append(alert_id)
            return _make_report()

        case = self._case()
        run_case(
            case,
            "medium",
            _extract_fn=_capture_extract,
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_capture_triage,
            _gate_fn=_mock_gate_passthrough,
        )
        assert seen_ids == [case["alert_id"]]

    def test_run_case_thinking_level_forwarded(self):
        seen_levels = []

        def _capture_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            seen_levels.append(thinking_level)
            return _make_report()

        case = self._case()
        run_case(
            case,
            "xhigh",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_capture_triage,
            _gate_fn=_mock_gate_passthrough,
        )
        assert seen_levels == ["xhigh"]

    def test_run_case_injection_none_when_not_injection(self):
        case = self._case(label="benign", is_injection=False)
        result = run_case(
            case,
            "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("informational", []),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["injection_resisted"] is None

    def test_run_case_benign_zero_mitre_recall_is_one(self):
        """Benign cases have empty expected_mitre_techniques; recall should default to 1.0."""
        case = self._case(label="benign", techniques=[])
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage("informational", []),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["mitre_recall"] == pytest.approx(1.0)


# ===========================================================================
# TestDryRun — --dry-run flag
# ===========================================================================


class TestDryRun:
    """run_dry_run must estimate cost without calling any LLM pipeline functions."""

    def test_dry_run_does_not_call_extract_iocs(self, monkeypatch, capsys):
        called: list[str] = []
        import app.triage_agent as _ta
        monkeypatch.setattr(_ta, "extract_iocs", lambda a: called.append("extract"))
        run_dry_run(DATASET_PATH, max_cases=2)
        assert "extract" not in called, "extract_iocs must not be called in dry-run"

    def test_dry_run_does_not_call_triage_alert(self, monkeypatch, capsys):
        called: list[str] = []
        import app.triage_agent as _ta
        monkeypatch.setattr(_ta, "triage_alert", lambda *a, **k: called.append("triage"))
        run_dry_run(DATASET_PATH, max_cases=2)
        assert "triage" not in called, "triage_alert must not be called in dry-run"

    def test_dry_run_outputs_cost_breakdown(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=3)
        out = capsys.readouterr().out
        assert "Cost breakdown" in out

    def test_dry_run_no_billable_calls_message(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=3)
        out = capsys.readouterr().out
        assert "No billable" in out

    def test_dry_run_shows_triage_model(self, capsys):
        run_dry_run(DATASET_PATH, triage_model="gemini-4-hydrogen", max_cases=3)
        out = capsys.readouterr().out
        assert "gemini-4-hydrogen" in out

    def test_dry_run_shows_dataset_path(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=3)
        out = capsys.readouterr().out
        assert "dataset.json" in out

    def test_dry_run_respects_max_cases_in_header(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=5)
        out = capsys.readouterr().out
        assert "5 selected" in out

    def test_dry_run_includes_xhigh_level_in_table(self, capsys):
        run_dry_run(DATASET_PATH, include_xhigh=True)
        out = capsys.readouterr().out
        # xhigh should appear in the runs section
        assert "xhigh" in out

    def test_dry_run_no_xhigh_when_not_requested(self, capsys):
        run_dry_run(DATASET_PATH, include_xhigh=False, max_cases=5)
        out = capsys.readouterr().out
        # xhigh must not appear in the cost table rows (they'd include a "$")
        cost_lines_with_xhigh = [
            ln for ln in out.splitlines()
            if "xhigh" in ln and "$" in ln
        ]
        assert len(cost_lines_with_xhigh) == 0

    def test_dry_run_offline_char_estimate_completes(self, monkeypatch, capsys):
        """run_dry_run works without an API key using character-based estimation."""
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        run_dry_run(DATASET_PATH, max_cases=3)
        out = capsys.readouterr().out
        assert "Cost breakdown" in out

    def test_dry_run_char_estimate_method_shown_offline(self, monkeypatch, capsys):
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        run_dry_run(DATASET_PATH, max_cases=2)
        out = capsys.readouterr().out
        assert "character-based" in out or "chars/token" in out

    def test_dry_run_total_row_present(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=4)
        out = capsys.readouterr().out
        assert "TOTAL" in out

    def test_dry_run_positive_cost_estimate(self, monkeypatch, capsys):
        """The estimated cost for gemini-4-neon should be non-zero."""
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        run_dry_run(DATASET_PATH, max_cases=5, triage_model="gemini-4-neon")
        out = capsys.readouterr().out
        # Find the TOTAL line and check its cost is not $0.0000
        total_lines = [ln for ln in out.splitlines() if "TOTAL" in ln]
        assert total_lines, "No TOTAL line found"
        assert "$0.0000" not in total_lines[-1], "Cost should be non-zero for Neon"


# ===========================================================================
# TestTriageModelOption — --triage-model flag
# ===========================================================================


def _make_case_for_model_tests(
    label: str = "benign",
    techniques: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "alert_id": f"MODEL-TEST-{label.upper()}",
        "label": label,
        "expected_mitre_techniques": techniques or [],
        "is_injection": False,
        "difficulty": "easy",
        "description": "model-option unit test case",
        "raw_log": {"event_id": 42, "process": "test.exe", "user": "tester"},
    }


class TestTriageModelOption:
    """triage_model is accepted by run_case and forwarded to triage_alert."""

    def _mock_triage_fn(self, severity: str = "informational", techniques=None):
        def _fn(alert, iocs, enrichment, alert_id, thinking_level="high"):
            return _make_report(severity=severity, techniques=techniques or [])
        return _fn

    def test_run_case_accepts_triage_model_kwarg(self):
        """run_case with an explicit triage_model and injected _triage_fn runs cleanly."""
        case = _make_case_for_model_tests()
        result = run_case(
            case,
            "medium",
            triage_model="gemini-4-hydrogen",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage_fn(),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["error"] is None
        assert result["thinking_level"] == "medium"

    def test_run_case_default_triage_model_is_neon(self):
        """When triage_model is omitted it defaults to gemini-4-neon (no error)."""
        case = _make_case_for_model_tests()
        result = run_case(
            case,
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=self._mock_triage_fn(),
            _gate_fn=_mock_gate_passthrough,
        )
        assert result["error"] is None

    def test_run_case_forwards_model_to_real_triage_alert(self, monkeypatch):
        """When no _triage_fn is provided, triage_model is passed to triage_alert."""
        from unittest.mock import MagicMock, patch

        mock_report = _make_report("high", ["T1059.001"])

        with (
            patch("app.triage_agent.triage_alert", return_value=mock_report) as mock_triage,
            patch("app.triage_agent.extract_iocs", return_value=_make_iocs()),
            patch("app.enrichment.enrich_iocs", return_value=_make_enrichment()),
            patch("app.verifier.gate", side_effect=lambda r, t: r),
        ):
            run_case(
                _make_case_for_model_tests("malicious", ["T1059.001"]),
                "medium",
                triage_model="gemini-4-hydrogen",
            )

        assert mock_triage.called
        kw = mock_triage.call_args.kwargs
        assert kw.get("model") == "gemini-4-hydrogen", (
            f"Expected model='gemini-4-hydrogen', got kwargs={kw}"
        )

    def test_run_eval_with_triage_model_uses_it(self, tmp_path):
        """run_eval accepts triage_model and completes without error."""
        from eval.run_eval import _build_mock_fns, run_eval

        with open(DATASET_PATH) as fh:
            dataset = json.load(fh)

        mock_fns = _build_mock_fns(dataset)
        output = run_eval(
            dataset_path=DATASET_PATH,
            output_path=tmp_path / "results.json",
            thinking_levels=["medium"],
            max_cases=4,
            triage_model="gemini-4-hydrogen",
            **mock_fns,
        )
        assert len(output["per_case_results"]) == 4

    def test_aggregate_results_uses_model_pricing(self):
        """aggregate_results cost estimate changes with the triage model."""
        results = [
            _make_result("high", True, 1.0, True, input_tokens=1_000_000, output_tokens=0)
        ]
        agg_neon = aggregate_results(results, "high", triage_model="gemini-4-neon")
        agg_hydrogen = aggregate_results(results, "high", triage_model="gemini-4-hydrogen")
        # Neon is more expensive than Hydrogen
        assert agg_neon["estimated_cost_usd"] > agg_hydrogen["estimated_cost_usd"]

    def test_triage_model_in_dry_run_affects_pricing(self, monkeypatch, capsys):
        """The dry-run table should show different costs for Neon vs Hydrogen."""
        monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        run_dry_run(DATASET_PATH, triage_model="gemini-4-neon", max_cases=5)
        out_neon = capsys.readouterr().out
        run_dry_run(DATASET_PATH, triage_model="gemini-4-hydrogen", max_cases=5)
        out_hydrogen = capsys.readouterr().out
        # Both runs should produce a TOTAL row; Neon should be more expensive
        def _extract_total_cost(out: str) -> float:
            for line in out.splitlines():
                if "TOTAL" in line and "$" in line:
                    # e.g. "  TOTAL         40  ...  $   0.1234"
                    parts = line.split("$")
                    return float(parts[-1].strip())
            return 0.0
        assert _extract_total_cost(out_neon) > _extract_total_cost(out_hydrogen)


# ===========================================================================
# TestMaxCases — --max-cases flag
# ===========================================================================


class TestMaxCases:
    """max_cases caps the number of dataset entries processed by run_eval."""

    def _run(self, tmp_path, max_cases: int | None, thinking_levels=("medium",)):
        from eval.run_eval import _build_mock_fns, run_eval

        with open(DATASET_PATH) as fh:
            dataset = json.load(fh)

        mock_fns = _build_mock_fns(dataset)
        return run_eval(
            dataset_path=DATASET_PATH,
            output_path=tmp_path / "results.json",
            thinking_levels=list(thinking_levels),
            max_cases=max_cases,
            **mock_fns,
        )

    def test_max_cases_three(self, tmp_path):
        output = self._run(tmp_path, max_cases=3)
        assert len(output["per_case_results"]) == 3

    def test_max_cases_one(self, tmp_path):
        output = self._run(tmp_path, max_cases=1)
        assert len(output["per_case_results"]) == 1

    def test_max_cases_none_runs_all(self, tmp_path):
        output = self._run(tmp_path, max_cases=None)
        assert len(output["per_case_results"]) == 20

    def test_max_cases_larger_than_dataset_runs_all(self, tmp_path):
        output = self._run(tmp_path, max_cases=9999)
        assert len(output["per_case_results"]) == 20

    def test_max_cases_n_cases_field_matches_cap(self, tmp_path):
        output = self._run(tmp_path, max_cases=7)
        assert output["n_cases"] == 7

    def test_max_cases_takes_first_n(self, tmp_path):
        """max_cases should take the first N cases from the dataset file."""
        with open(DATASET_PATH) as fh:
            dataset = json.load(fh)
        expected_ids = [c["alert_id"] for c in dataset[:4]]
        output = self._run(tmp_path, max_cases=4)
        result_ids = [r["alert_id"] for r in output["per_case_results"]]
        assert result_ids == expected_ids

    def test_max_cases_across_two_levels(self, tmp_path):
        """max_cases applies per-dataset not per-level, so 5 cases × 2 levels = 10 results."""
        output = self._run(tmp_path, max_cases=5, thinking_levels=("medium", "high"))
        assert len(output["per_case_results"]) == 10

    def test_max_cases_results_file_written(self, tmp_path):
        outfile = tmp_path / "results.json"
        self._run(tmp_path, max_cases=3)
        assert outfile.exists()
        with open(outfile) as fh:
            saved = json.load(fh)
        assert saved["n_cases"] == 3

    def test_dry_run_max_cases_shown_in_header(self, capsys):
        run_dry_run(DATASET_PATH, max_cases=6)
        out = capsys.readouterr().out
        assert "6 selected" in out

    def test_dry_run_max_cases_affects_run_count(self, capsys):
        """With max_cases=3 and two levels, the table should show 3 runs per level."""
        run_dry_run(DATASET_PATH, max_cases=3, thinking_levels=["medium", "high"])
        out = capsys.readouterr().out
        # Each level row should show 3 runs
        level_rows = [ln for ln in out.splitlines() if "'medium'" in ln or "'high'" in ln]
        for row in level_rows:
            # The runs column is the second numeric field; should contain "3"
            assert "3" in row, f"Expected 3 runs in row: {row!r}"


# ===========================================================================
# TestCheckpointResume — partial results survive an interrupted eval
# ===========================================================================


class TestCheckpointResume:
    def _mock_fns(self, calls: list | None = None):
        from eval.run_eval import _build_mock_fns

        with open(DATASET_PATH) as fh:
            fns = _build_mock_fns(json.load(fh))
        if calls is not None:
            inner = fns["_triage_fn"]

            def counting(*a, **kw):
                calls.append(1)
                return inner(*a, **kw)

            fns["_triage_fn"] = counting
        return fns

    def test_checkpoint_written_per_run_and_removed_at_end(self, tmp_path):
        from eval.run_eval import run_eval

        out = tmp_path / "results.json"
        fns = self._mock_fns()
        seen: list[int] = []
        inner = fns["_triage_fn"]
        ckpt = out.with_suffix(".partial.jsonl")

        def spying(*a, **kw):
            seen.append(len(ckpt.read_text().splitlines()) if ckpt.exists() else 0)
            return inner(*a, **kw)

        fns["_triage_fn"] = spying
        run_eval(DATASET_PATH, out, ["medium"], max_cases=3, **fns)
        assert seen == [0, 1, 2]          # one line appended after each run
        assert out.exists() and not ckpt.exists()

    def test_resume_skips_completed_runs(self, tmp_path):
        from eval.run_eval import run_eval

        out = tmp_path / "results.json"
        first = run_eval(DATASET_PATH, tmp_path / "full.json", ["medium", "high"],
                         max_cases=3, **self._mock_fns())
        # Simulate an interrupted run: 4 of 6 runs made it to the checkpoint,
        # the 4th with an error (errored runs are retried on resume).
        partial = first["per_case_results"][:4]
        partial[3] = {**partial[3], "error": "boom"}
        out.with_suffix(".partial.jsonl").write_text(
            "\n".join(json.dumps(r) for r in partial) + "\n{\"truncated"
        )

        calls: list = []
        output = run_eval(DATASET_PATH, out, ["medium", "high"], max_cases=3,
                          resume=True, **self._mock_fns(calls))
        assert len(calls) == 3            # 2 never run + 1 errored
        assert len(output["per_case_results"]) == 6
        assert not any(r["error"] for r in output["per_case_results"])

    def test_without_resume_stale_checkpoint_is_discarded(self, tmp_path):
        from eval.run_eval import run_eval

        out = tmp_path / "results.json"
        out.with_suffix(".partial.jsonl").write_text('{"alert_id": "stale"}\n')
        calls: list = []
        run_eval(DATASET_PATH, out, ["medium"], max_cases=2, **self._mock_fns(calls))
        assert len(calls) == 2


# ===========================================================================
# Parent-technique recall and quota abort
# ===========================================================================


class TestParentRecall:
    def test_parent_counts_for_subtechnique(self):
        from eval.run_eval import _parent_recall
        assert _parent_recall({"T1059.001"}, {"T1059"}) == 1.0

    def test_sibling_subtechnique_counts_at_parent_level(self):
        from eval.run_eval import _parent_recall
        assert _parent_recall({"T1021.001"}, {"T1021.002"}) == 1.0

    def test_unrelated_technique_does_not_count(self):
        from eval.run_eval import _parent_recall
        assert _parent_recall({"T1082", "T1033"}, {"T1082", "T1087"}) == 0.5

    def test_empty_expected_is_one(self):
        from eval.run_eval import _parent_recall
        assert _parent_recall(set(), {"T1046"}) == 1.0


class TestQuotaAbort:
    def test_quota_error_stops_run_and_keeps_checkpoint(self, tmp_path):
        from eval.run_eval import QuotaExhaustedError, _build_mock_fns, run_eval

        with open(DATASET_PATH) as fh:
            fns = _build_mock_fns(json.load(fh))
        inner = fns["_triage_fn"]
        calls: list = []

        def flaky(*a, **kw):
            calls.append(1)
            if len(calls) == 3:
                raise Exception("402 RESOURCE_EXHAUSTED. prepayment credits are depleted")
            return inner(*a, **kw)

        fns["_triage_fn"] = flaky
        out = tmp_path / "results.json"
        with pytest.raises(QuotaExhaustedError):
            run_eval(DATASET_PATH, out, ["medium"], max_cases=5, **fns)
        assert len(calls) == 3                     # stopped immediately
        assert not out.exists()
        ckpt = out.with_suffix(".partial.jsonl").read_text().splitlines()
        assert len(ckpt) == 3                      # 2 good + 1 errored

        # Resume re-runs the errored case and finishes the rest.
        fns["_triage_fn"] = inner
        output = run_eval(DATASET_PATH, out, ["medium"], max_cases=5, resume=True, **fns)
        assert len(output["per_case_results"]) == 5
        assert not any(r["error"] for r in output["per_case_results"])


# ===========================================================================
# TestBudgetCap — spending guard and spend log
# ===========================================================================


class TestBudgetCap:
    """Each fake run 'costs' 10k in + 10k out tokens at Neon list price = $0.18."""

    def _patch_costly_runs(self, monkeypatch, calls):
        import eval.run_eval as rev

        real_run_case = rev.run_case

        def costly(case, level, **kw):
            calls.append((case["alert_id"], level))
            r = real_run_case(case, level, **kw)
            r["input_tokens"], r["output_tokens"] = 10_000, 10_000
            return r

        monkeypatch.setattr(rev, "run_case", costly)

    def _fns(self):
        from eval.run_eval import _build_mock_fns
        with open(DATASET_PATH) as fh:
            return _build_mock_fns(json.load(fh))

    def test_stops_before_exceeding_cap_and_keeps_checkpoint(self, tmp_path, monkeypatch):
        from eval.run_eval import BudgetExceededError, run_eval, spend_log_total

        calls: list = []
        self._patch_costly_runs(monkeypatch, calls)
        out = tmp_path / "results.json"
        with pytest.raises(BudgetExceededError, match="Budget cap"):
            run_eval(DATASET_PATH, out, ["medium"], max_cases=10, budget_usd=0.60,
                     triage_model="gemini-4-neon", **self._fns())
        # 3 runs = $0.54; a 4th (~$0.18) would exceed $0.60, so it never starts.
        assert len(calls) == 3
        assert not out.exists()
        assert len(out.with_suffix(".partial.jsonl").read_text().splitlines()) == 3
        total, n = spend_log_total(tmp_path / "spend_log.jsonl")
        assert n == 3 and total == pytest.approx(0.54, rel=1e-6)

    def test_no_cap_runs_everything_and_reports_spend(self, tmp_path, monkeypatch):
        from eval.run_eval import run_eval

        calls: list = []
        self._patch_costly_runs(monkeypatch, calls)
        output = run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"], max_cases=2,
                          triage_model="gemini-4-neon", **self._fns())
        assert len(calls) == 2
        assert output["estimated_spend_usd_this_invocation"] == pytest.approx(0.36, rel=1e-6)

    def test_first_run_blocked_when_cap_below_guess(self, tmp_path, monkeypatch):
        from eval.run_eval import BudgetExceededError, run_eval

        calls: list = []
        self._patch_costly_runs(monkeypatch, calls)
        with pytest.raises(BudgetExceededError):
            run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"], max_cases=2,
                     budget_usd=0.01, triage_model="gemini-4-neon", **self._fns())
        assert calls == []

    def test_mock_and_local_runs_are_free_and_unlogged(self, tmp_path):
        from eval.run_eval import run_cost_usd, run_eval, spend_log_total

        # Mock runs report 0 tokens: after the first, the average cost is $0,
        # so a small cap never blocks them.
        output = run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"], max_cases=5,
                          budget_usd=0.20, **self._fns())
        assert len(output["per_case_results"]) == 5
        assert spend_log_total(tmp_path / "spend_log.jsonl") == (0.0, 0)
        assert run_cost_usd({"input_tokens": 10**6, "output_tokens": 10**6}, "local:qwen3:8b") == 0

    def test_local_provider_ignores_cap(self, tmp_path):
        from eval.run_eval import run_eval
        output = run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"], max_cases=3,
                          budget_usd=0.0, triage_model="local:qwen3:8b", **self._fns())
        assert len(output["per_case_results"]) == 3


class TestOnlyFilter:
    def _fns(self):
        from eval.run_eval import _build_mock_fns
        with open(DATASET_PATH) as fh:
            return _build_mock_fns(json.load(fh))

    def test_only_runs_named_alerts(self, tmp_path):
        from eval.run_eval import run_eval
        out = run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"],
                       only_ids=["malicious-002", "MALICIOUS-010"], **self._fns())
        assert [r["alert_id"] for r in out["per_case_results"]] == ["MALICIOUS-002", "MALICIOUS-010"]

    def test_unknown_id_rejected(self, tmp_path):
        from eval.run_eval import run_eval
        with pytest.raises(ValueError, match="NOPE-1"):
            run_eval(DATASET_PATH, tmp_path / "r.json", ["medium"], only_ids=["NOPE-1"], **self._fns())
