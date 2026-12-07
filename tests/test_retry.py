"""
Unit tests for the generate_content retry helper in app/triage_agent.py.

All tests are deterministic — no live API calls are made.  time.sleep and
random.uniform are patched so tests run instantly and produce predictable delays.

Coverage:
  TestIsTransient503       — _is_transient_503 classification
  TestGenerateWithRetry    — _generate_with_retry behaviour
  TestRunCaseRetryTracking — eval harness captures retry_count / retry_wait_ms
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.triage_agent import (
    _RETRY_MAX_ATTEMPTS,
    _accumulate_token_usage,
    _generate_with_retry,
    _get_retry_stats,
    _is_transient_503,
    _pipeline_retry_stats,
    _reset_retry_stats,
)


# ---------------------------------------------------------------------------
# Fake exception classes — mimic the shapes the google-genai SDK produces
# ---------------------------------------------------------------------------

class _Unavailable503(Exception):
    """HTTP status code 503 in the message."""
    def __str__(self) -> str:
        return "503 UNAVAILABLE: The service is temporarily unavailable."


class _UnavailableText(Exception):
    """'UNAVAILABLE' in message but no numeric code."""
    def __str__(self) -> str:
        return "UNAVAILABLE: backend overloaded, please retry"


class _ServiceUnavailableClassName(Exception):
    """Class name matches 'ServiceUnavailable'."""


class _Unavailable503Lower(Exception):
    """Lower-case variant — detection must be case-insensitive."""
    def __str__(self) -> str:
        return "service unavailable, http 503"


class _BadRequest(Exception):
    """Non-transient — should never be retried."""
    def __str__(self) -> str:
        return "400 INVALID_ARGUMENT: The request body is malformed."


class _AuthError(Exception):
    def __str__(self) -> str:
        return "401 UNAUTHENTICATED: API key not valid."


# ---------------------------------------------------------------------------
# Shared helpers for constructing mock genai.Client objects
# ---------------------------------------------------------------------------

def _make_client(*side_effects: Any) -> MagicMock:
    """Return a MagicMock whose .models.generate_content raises/returns in order."""
    client = MagicMock()
    client.models.generate_content.side_effect = list(side_effects)
    return client


# ===========================================================================
# TestIsTransient503
# ===========================================================================


class TestIsTransient503:
    def test_503_numeric_code_in_message(self):
        assert _is_transient_503(_Unavailable503())

    def test_unavailable_text_in_message(self):
        assert _is_transient_503(_UnavailableText())

    def test_service_unavailable_class_name(self):
        assert _is_transient_503(_ServiceUnavailableClassName("some detail"))

    def test_lowercase_unavailable_case_insensitive(self):
        assert _is_transient_503(_Unavailable503Lower())

    def test_plain_unavailable_string(self):
        assert _is_transient_503(Exception("UNAVAILABLE: retry later"))

    def test_503_in_plain_string(self):
        assert _is_transient_503(Exception("HTTP 503 received from upstream"))

    def test_bad_request_not_transient(self):
        assert not _is_transient_503(_BadRequest())

    def test_auth_error_not_transient(self):
        assert not _is_transient_503(_AuthError())

    def test_value_error_not_transient(self):
        assert not _is_transient_503(ValueError("bad value passed"))

    def test_runtime_error_not_transient(self):
        assert not _is_transient_503(RuntimeError("unexpected condition"))

    def test_connection_error_not_transient(self):
        assert not _is_transient_503(ConnectionError("network unreachable"))


# ===========================================================================
# TestGenerateWithRetry
# ===========================================================================


class TestGenerateWithRetry:
    """_generate_with_retry behaviour — sleep and random are patched for speed."""

    def test_success_on_first_attempt_no_sleep(self):
        mock_resp = MagicMock()
        client = _make_client(mock_resp)
        with patch("app.triage_agent.time.sleep") as mock_sleep:
            result = _generate_with_retry(client, model="m", contents="hi")
        assert result is mock_resp
        mock_sleep.assert_not_called()
        assert client.models.generate_content.call_count == 1

    def test_retries_once_on_503_then_succeeds(self):
        mock_resp = MagicMock()
        client = _make_client(_Unavailable503(), mock_resp)
        _reset_retry_stats()
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                result = _generate_with_retry(client, model="m", contents="hi")
        assert result is mock_resp
        assert client.models.generate_content.call_count == 2
        count, _, _, _ = _get_retry_stats()
        assert count == 1

    def test_retries_twice_on_503_then_succeeds(self):
        mock_resp = MagicMock()
        client = _make_client(_Unavailable503(), _Unavailable503(), mock_resp)
        _reset_retry_stats()
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                result = _generate_with_retry(client, model="m", contents="hi")
        assert result is mock_resp
        assert client.models.generate_content.call_count == 3
        count, _, _, _ = _get_retry_stats()
        assert count == 2

    def test_unavailable_text_triggers_retry(self):
        mock_resp = MagicMock()
        client = _make_client(_UnavailableText(), mock_resp)
        _reset_retry_stats()
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                result = _generate_with_retry(client, model="m", contents="hi")
        assert result is mock_resp
        count, _, _, _ = _get_retry_stats()
        assert count == 1

    def test_raises_after_max_retries_exhausted(self):
        client = _make_client(*[_Unavailable503()] * (_RETRY_MAX_ATTEMPTS + 1))
        _reset_retry_stats()
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                with pytest.raises(_Unavailable503):
                    _generate_with_retry(client, model="m", contents="hi")
        # Exactly _RETRY_MAX_ATTEMPTS + 1 total attempts (1 initial + 4 retries)
        assert client.models.generate_content.call_count == _RETRY_MAX_ATTEMPTS + 1

    def test_max_retries_exhausted_stats_match(self):
        client = _make_client(*[_Unavailable503()] * (_RETRY_MAX_ATTEMPTS + 1))
        _reset_retry_stats()
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                with pytest.raises(_Unavailable503):
                    _generate_with_retry(client, model="m", contents="hi")
        count, _, _, _ = _get_retry_stats()
        assert count == _RETRY_MAX_ATTEMPTS

    def test_non_transient_error_not_retried(self):
        client = _make_client(_BadRequest())
        with patch("app.triage_agent.time.sleep") as mock_sleep:
            with pytest.raises(_BadRequest):
                _generate_with_retry(client, model="m", contents="hi")
        mock_sleep.assert_not_called()
        assert client.models.generate_content.call_count == 1

    def test_auth_error_not_retried(self):
        client = _make_client(_AuthError())
        with patch("app.triage_agent.time.sleep") as mock_sleep:
            with pytest.raises(_AuthError):
                _generate_with_retry(client, model="m", contents="hi")
        mock_sleep.assert_not_called()

    def test_sleep_duration_is_exponential(self):
        """Each successive sleep should be longer than the previous one."""
        mock_resp = MagicMock()
        # Three failures then success → two sleeps
        client = _make_client(_Unavailable503(), _Unavailable503(), _Unavailable503(), mock_resp)
        sleep_durations: list[float] = []
        with patch(
            "app.triage_agent.time.sleep",
            side_effect=lambda s: sleep_durations.append(s),
        ):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                _generate_with_retry(client, model="m", contents="hi")
        assert len(sleep_durations) == 3
        # 1.5 * 2^0 < 1.5 * 2^1 < 1.5 * 2^2
        assert sleep_durations[0] < sleep_durations[1] < sleep_durations[2]

    def test_sleep_respects_cap(self):
        """With a very high multiplier the cap should clamp the delay."""
        from app import triage_agent as _ta
        original_cap = _ta._RETRY_CAP
        _ta._RETRY_CAP = 1.0  # very low cap for the test
        mock_resp = MagicMock()
        client = _make_client(_Unavailable503(), _Unavailable503(), mock_resp)
        sleep_durations: list[float] = []
        try:
            with patch(
                "app.triage_agent.time.sleep",
                side_effect=lambda s: sleep_durations.append(s),
            ):
                with patch("app.triage_agent.random.uniform", return_value=0.0):
                    _generate_with_retry(client, model="m", contents="hi")
        finally:
            _ta._RETRY_CAP = original_cap
        for d in sleep_durations:
            assert d <= 1.0

    def test_retry_stats_accumulate_sleep_ms(self):
        """sleep_ms in stats must reflect actual sleep durations."""
        mock_resp = MagicMock()
        client = _make_client(_Unavailable503(), mock_resp)
        _reset_retry_stats()
        # Patch uniform to return 0 so delay = base * 2^0 = 1.5s
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                _generate_with_retry(client, model="m", contents="hi")
        _, sleep_ms, _, _ = _get_retry_stats()
        # 1.5s * 1000 = 1500ms (no jitter)
        assert sleep_ms == pytest.approx(1500.0, rel=1e-3)

    def test_reset_clears_accumulated_stats(self):
        _pipeline_retry_stats["count"] = 7
        _pipeline_retry_stats["sleep_ms"] = 99999.0
        _reset_retry_stats()
        count, sleep_ms, _, _ = _get_retry_stats()
        assert count == 0
        assert sleep_ms == 0.0

    def test_kwargs_forwarded_to_generate_content(self):
        """All keyword arguments must be forwarded verbatim."""
        mock_resp = MagicMock()
        client = _make_client(mock_resp)
        sentinel_config = MagicMock()
        with patch("app.triage_agent.time.sleep"):
            _generate_with_retry(
                client,
                model="gemini-4-neon",
                contents="the prompt",
                config=sentinel_config,
            )
        client.models.generate_content.assert_called_once_with(
            model="gemini-4-neon",
            contents="the prompt",
            config=sentinel_config,
        )


# ===========================================================================
# TestRunCaseRetryTracking
# ===========================================================================


def _make_iocs(alert_id: str = "") -> Any:
    from app.schemas import ExtractedIOCs
    return ExtractedIOCs(alert_id=alert_id, iocs=[])


def _make_enrichment() -> Any:
    from app.schemas import EnrichmentBundle
    return EnrichmentBundle()


def _make_report(severity: str = "informational", techniques=None) -> Any:
    from app.schemas import MITRETechnique, TriageReport, TriageStatus
    mitre = [
        MITRETechnique(
            technique_id=tid,
            technique_name=f"T {tid}",
            tactic="Execution",
            confidence=0.9,
        )
        for tid in (techniques or [])
    ]
    sigma = (
        "title: Test\nstatus: test\nlogsource:\n  product: windows\n"
        "detection:\n  keywords:\n    - kw\n  condition: keywords\n"
    )
    return TriageReport(
        alert_id="",
        severity=severity,
        summary="test",
        kill_chain_stage="None",
        mitre_techniques=mitre,
        citations=[],
        sigma_rule=sigma,
        recommended_action="monitor",
        status=TriageStatus.READY_FOR_ANALYST,
        verification_errors=[],
    )


def _mock_gate(report, _raw):
    return report


def _make_case(label: str = "benign") -> dict:
    return {
        "alert_id": f"RETRY-TEST-{label.upper()}",
        "label": label,
        "expected_mitre_techniques": [],
        "is_injection": False,
        "difficulty": "easy",
        "description": "retry unit test case",
        "raw_log": {"event_id": 1, "process": "test.exe"},
    }


class TestRunCaseRetryTracking:
    """run_case result dict captures retry_count and retry_wait_ms without live calls."""

    def test_result_has_retry_count_field(self):
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert "retry_count" in result

    def test_result_has_retry_wait_ms_field(self):
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert "retry_wait_ms" in result

    def test_no_retry_gives_zero_count(self):
        """Mock pipeline does not touch _pipeline_retry_stats → count stays 0."""
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert result["retry_count"] == 0
        assert result["retry_wait_ms"] == 0.0

    def test_simulated_retry_count_surfaced_in_result(self):
        """Simulate what _generate_with_retry does by writing into _pipeline_retry_stats."""
        from eval.run_eval import run_case

        def _triage_with_retries(alert, iocs, enrichment, alert_id, thinking_level="high"):
            # Mimic two 503 retries that happened inside _generate_with_retry
            _pipeline_retry_stats["count"] = 2
            _pipeline_retry_stats["sleep_ms"] = 4500.0
            return _make_report("high")

        result = run_case(
            _make_case("malicious"),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_triage_with_retries,
            _gate_fn=_mock_gate,
        )
        assert result["retry_count"] == 2
        assert result["retry_wait_ms"] == pytest.approx(4500.0, rel=1e-3)

    def test_retry_count_in_failed_result_path(self):
        """retry_count must also appear in the exception / FAILED result dict."""
        from eval.run_eval import run_case

        def _failing_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            _pipeline_retry_stats["count"] = 4
            _pipeline_retry_stats["sleep_ms"] = 22500.0
            raise RuntimeError("model never recovered")

        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_failing_triage,
            _gate_fn=_mock_gate,
        )
        assert result["verdict"] == "FAILED"
        assert result["retry_count"] == 4
        assert result["retry_wait_ms"] == pytest.approx(22500.0, rel=1e-3)

    def test_retry_stats_reset_between_consecutive_run_case_calls(self):
        """Stats from one run must not leak into the next."""
        from eval.run_eval import run_case

        call_index = [0]

        def _triage_first_retries_second_clean(alert, iocs, enrichment, alert_id, thinking_level="high"):
            if call_index[0] == 0:
                _pipeline_retry_stats["count"] = 3
                _pipeline_retry_stats["sleep_ms"] = 9000.0
            # second call: stats already reset by run_case before we get here
            call_index[0] += 1
            return _make_report()

        case = _make_case()

        # First run — will populate stats
        r1 = run_case(
            case, "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_triage_first_retries_second_clean,
            _gate_fn=_mock_gate,
        )
        assert r1["retry_count"] == 3

        # Second run — stats must be reset before pipeline runs
        r2 = run_case(
            case, "medium",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_triage_first_retries_second_clean,
            _gate_fn=_mock_gate,
        )
        assert r2["retry_count"] == 0, (
            "Retry stats from previous run must not bleed into next run"
        )


# ===========================================================================
# TestTokenAccumulation
# ===========================================================================


class TestTokenAccumulation:
    """_accumulate_token_usage, token fields in _pipeline_retry_stats, and run_case integration."""

    def test_get_retry_stats_returns_four_tuple(self):
        result = _get_retry_stats()
        assert len(result) == 4

    def test_accumulate_reads_all_three_fields(self):
        _reset_retry_stats()
        mock_resp = MagicMock()
        mock_resp.usage_metadata.prompt_token_count = 100
        mock_resp.usage_metadata.candidates_token_count = 50
        mock_resp.usage_metadata.thoughts_token_count = 25
        _accumulate_token_usage(mock_resp)
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 100
        assert output_tokens == 75  # 50 + 25

    def test_accumulate_handles_none_thoughts(self):
        _reset_retry_stats()
        mock_resp = MagicMock()
        mock_resp.usage_metadata.prompt_token_count = 100
        mock_resp.usage_metadata.candidates_token_count = 50
        mock_resp.usage_metadata.thoughts_token_count = None
        _accumulate_token_usage(mock_resp)
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 100
        assert output_tokens == 50

    def test_accumulate_handles_none_usage_metadata(self):
        _reset_retry_stats()
        mock_resp = MagicMock()
        mock_resp.usage_metadata = None
        _accumulate_token_usage(mock_resp)
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 0
        assert output_tokens == 0

    def test_accumulate_handles_missing_attribute(self):
        """Should not raise even if usage_metadata has unexpected structure."""
        _reset_retry_stats()
        mock_resp = MagicMock(spec=[])  # no attributes at all
        _accumulate_token_usage(mock_resp)
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 0
        assert output_tokens == 0

    def test_tokens_accumulate_across_calls(self):
        _reset_retry_stats()
        for _ in range(2):
            resp = MagicMock()
            resp.usage_metadata.prompt_token_count = 100
            resp.usage_metadata.candidates_token_count = 50
            resp.usage_metadata.thoughts_token_count = 0
            _accumulate_token_usage(resp)
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 200
        assert output_tokens == 100

    def test_reset_zeroes_tokens(self):
        _pipeline_retry_stats["input_tokens"] = 500
        _pipeline_retry_stats["output_tokens"] = 300
        _reset_retry_stats()
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 0
        assert output_tokens == 0

    def test_generate_with_retry_accumulates_tokens_on_success(self):
        _reset_retry_stats()
        mock_resp = MagicMock()
        mock_resp.usage_metadata.prompt_token_count = 100
        mock_resp.usage_metadata.candidates_token_count = 50
        mock_resp.usage_metadata.thoughts_token_count = 10
        client = _make_client(mock_resp)
        with patch("app.triage_agent.time.sleep"):
            _generate_with_retry(client, model="m", contents="hi")
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 100
        assert output_tokens == 60  # 50 + 10

    def test_generate_with_retry_accumulates_tokens_after_503_recovery(self):
        """Token accumulation must work even when first attempt raised 503."""
        _reset_retry_stats()
        mock_resp = MagicMock()
        mock_resp.usage_metadata.prompt_token_count = 80
        mock_resp.usage_metadata.candidates_token_count = 40
        mock_resp.usage_metadata.thoughts_token_count = 0
        client = _make_client(_Unavailable503(), mock_resp)
        with patch("app.triage_agent.time.sleep"):
            with patch("app.triage_agent.random.uniform", return_value=0.0):
                _generate_with_retry(client, model="m", contents="hi")
        _, _, input_tokens, output_tokens = _get_retry_stats()
        assert input_tokens == 80
        assert output_tokens == 40

    def test_run_case_result_has_token_fields(self):
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert "input_tokens" in result
        assert "output_tokens" in result

    def test_run_case_tokens_from_pipeline_stats(self):
        from eval.run_eval import run_case

        def _triage_with_tokens(alert, iocs, enrichment, alert_id, thinking_level="high"):
            _pipeline_retry_stats["input_tokens"] = 1234
            _pipeline_retry_stats["output_tokens"] = 567
            return _make_report()

        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_triage_with_tokens,
            _gate_fn=_mock_gate,
        )
        assert result["input_tokens"] == 1234
        assert result["output_tokens"] == 567

    def test_run_case_mock_pipeline_tokens_zero(self):
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert result["input_tokens"] == 0
        assert result["output_tokens"] == 0


# ===========================================================================
# TestErrorClassification
# ===========================================================================


class TestErrorClassification:
    """_classify_error correctly categorises pipeline failures."""

    def test_quota_exhausted_429(self):
        from eval.run_eval import _classify_error
        exc = Exception("429 RESOURCE_EXHAUSTED quota exceeded")
        assert _classify_error(exc, 0) == "quota_exhausted"

    def test_quota_exhausted_resource_exhausted_text(self):
        from eval.run_eval import _classify_error
        exc = Exception("RESOURCE_EXHAUSTED: free tier daily limit reached")
        assert _classify_error(exc, 0) == "quota_exhausted"

    def test_503_unavailable_message(self):
        from eval.run_eval import _classify_error
        exc = Exception("503 UNAVAILABLE: service temporarily down")
        assert _classify_error(exc, 4) == "503_exhausted"

    def test_unavailable_in_class_name(self):
        from eval.run_eval import _classify_error
        exc = _ServiceUnavailableClassName()
        assert _classify_error(exc, 0) == "503_exhausted"

    def test_validation_error_class_name(self):
        from eval.run_eval import _classify_error

        class ValidationError(Exception):
            pass

        assert _classify_error(ValidationError("field required"), 0) == "validation_error"

    def test_json_decode_error(self):
        import json as _json
        from eval.run_eval import _classify_error
        exc = _json.JSONDecodeError("Expecting value", "", 0)
        assert _classify_error(exc, 0) == "validation_error"

    def test_pipeline_error_fallback(self):
        from eval.run_eval import _classify_error
        assert _classify_error(RuntimeError("unexpected"), 0) == "pipeline_error"

    def test_run_case_success_error_category_is_none(self):
        from eval.run_eval import run_case
        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=lambda a, i, e, aid, thinking_level="high": _make_report(),
            _gate_fn=_mock_gate,
        )
        assert result.get("error_category") is None

    def test_run_case_pipeline_error_category(self):
        from eval.run_eval import run_case

        def _failing_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            raise RuntimeError("model never recovered")

        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_failing_triage,
            _gate_fn=_mock_gate,
        )
        assert result["error_category"] == "pipeline_error"

    def test_run_case_quota_exhausted_category(self):
        from eval.run_eval import run_case

        def _quota_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            raise Exception("429 RESOURCE_EXHAUSTED: daily quota exceeded")

        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_quota_triage,
            _gate_fn=_mock_gate,
        )
        assert result["error_category"] == "quota_exhausted"

    def test_run_case_503_exhausted_category(self):
        from eval.run_eval import run_case

        def _unavailable_triage(alert, iocs, enrichment, alert_id, thinking_level="high"):
            raise Exception("503 UNAVAILABLE: backend overloaded")

        result = run_case(
            _make_case(),
            "high",
            _extract_fn=lambda a: _make_iocs(),
            _enrich_fn=lambda i: _make_enrichment(),
            _triage_fn=_unavailable_triage,
            _gate_fn=_mock_gate,
        )
        assert result["error_category"] == "503_exhausted"


# ===========================================================================
# Request timeouts
# ===========================================================================


class ReadTimeout(Exception):
    """Stand-in for httpx.ReadTimeout (matched by class name)."""


class TestTimeoutHandling:
    def test_read_timeout_is_transient(self):
        assert _is_transient_503(ReadTimeout("read operation"))

    def test_timed_out_message_is_transient(self):
        assert _is_transient_503(Exception("The read operation timed out"))

    def test_deadline_exceeded_is_transient(self):
        assert _is_transient_503(Exception("504 DEADLINE_EXCEEDED"))

    def test_default_timeout_ms(self, monkeypatch):
        from app.triage_agent import _llm_timeout_ms
        monkeypatch.delenv("WARDVANE_LLM_TIMEOUT_S", raising=False)
        assert _llm_timeout_ms() == 300_000

    def test_env_override_timeout(self, monkeypatch):
        from app.triage_agent import _llm_timeout_ms
        monkeypatch.setenv("WARDVANE_LLM_TIMEOUT_S", "45")
        assert _llm_timeout_ms() == 45_000

    def test_bad_env_value_falls_back(self, monkeypatch):
        from app.triage_agent import _llm_timeout_ms
        monkeypatch.setenv("WARDVANE_LLM_TIMEOUT_S", "soon")
        assert _llm_timeout_ms() == 300_000


# ===========================================================================
# Empty model responses (safety block / truncation)
# ===========================================================================


class TestEmptyResponse:
    def _resp(self, text):
        r = MagicMock()
        r.text = text
        r.usage_metadata = None
        r.prompt_feedback = None
        cand = MagicMock()
        cand.finish_reason = "SAFETY"
        r.candidates = [cand]
        return r

    def test_empty_then_ok_retries_once(self):
        from app.triage_agent import _generate_with_retry
        good = self._resp('{"ok": true}')
        client = _make_client(self._resp(None), good)
        assert _generate_with_retry(client, model="m", contents="x") is good
        assert client.models.generate_content.call_count == 2

    def test_repeated_empty_raises_with_reason(self):
        from app.triage_agent import EmptyModelResponse, _generate_with_retry
        client = _make_client(self._resp(None), self._resp(""), self._resp(None))
        with pytest.raises(EmptyModelResponse) as ei:
            _generate_with_retry(client, model="m", contents="x")
        assert "SAFETY" in str(ei.value)
        assert client.models.generate_content.call_count == 2

    def test_empty_response_classified(self):
        from app.triage_agent import EmptyModelResponse
        from eval.run_eval import _classify_error
        assert _classify_error(EmptyModelResponse("EMPTY_RESPONSE x"), 1) == "empty_response"

    def test_402_prepay_classified_as_quota(self):
        from eval.run_eval import _classify_error
        exc = Exception("402 RESOURCE_EXHAUSTED. prepayment credits are depleted")
        assert _classify_error(exc, 0) == "quota_exhausted"
