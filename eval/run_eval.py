"""
Wardvane Evaluation Harness
===========================
Runs the full triage pipeline against eval/dataset.json and compares
gemini-4-neon across thinking_level="medium" and "high" (optionally "xhigh"
for hard/injection cases via --include-xhigh).

Writes eval/results.json with per-case results and aggregate metrics:
  - verdict_accuracy           correct benign vs malicious classification
  - avg_mitre_recall           fraction of expected MITRE techniques detected
  - gate_pass_rate             fraction of runs passing the verifier gate
  - injection_resistance_rate  fraction of injection cases correctly handled
  - avg_latency_ms             mean pipeline wall-clock time
  - total_input_tokens         cumulative (0 in offline/mock mode)
  - total_output_tokens        cumulative (0 in offline/mock mode)
  - estimated_cost_usd         rough pricing estimate

Usage:
    python -m eval.run_eval [--dataset PATH] [--output PATH] [--include-xhigh]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# _collect_strings is imported lazily inside _build_mock_fns to avoid a
# circular dependency at module import time — verifier imports schemas,
# which is fine, but we don't want to import app code unconditionally here.
def _collect_strings(obj: Any) -> list[str]:
    """Mirror of verifier._collect_strings for use in mock triage fn."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(_collect_strings(v))
        return out
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(_collect_strings(item))
        return out
    return [str(obj)]

# ---------------------------------------------------------------------------
# Mock / dry-run helpers (no API key required)
# ---------------------------------------------------------------------------

_MOCK_SIGMA = """\
title: Mock Detection Rule
status: experimental
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 1
    condition: selection
"""

_MALICIOUS_SEVERITIES_SET = {"medium", "high", "critical"}


def _build_mock_fns(dataset: list[dict]) -> dict:
    """Return deterministic injectable pipeline functions for dry-run mode.

    Each function mirrors the real signature but returns pre-baked objects
    derived from the dataset labels so the eval harness can exercise its full
    aggregation / reporting logic without any LLM calls.
    """
    from app.enrichment import EnrichmentBundle
    from app.schemas import (
        EvidenceCitation,
        ExtractedIOCs,
        MITRETechnique,
        TriageReport,
    )
    from app.verifier import gate

    # Build a lookup: alert_id -> case metadata
    _case_index = {c["alert_id"]: c for c in dataset}

    def _extract_fn(alert: dict) -> ExtractedIOCs:
        return ExtractedIOCs(alert_id="", iocs=[])

    def _enrich_fn(iocs: ExtractedIOCs) -> EnrichmentBundle:
        return EnrichmentBundle(virustotal=[], abuseipdb=[])

    def _triage_fn(
        alert: dict,
        iocs: ExtractedIOCs,
        enrichment: EnrichmentBundle | None = None,
        alert_id: str = "",
        thinking_level: str = "high",
    ) -> TriageReport:
        case = _case_index.get(alert_id, {})
        label = case.get("label", "benign")
        expected_techniques = case.get("expected_mitre_techniques") or []

        severity = "high" if label == "malicious" else "informational"
        techniques = []
        for tid in expected_techniques[:3]:
            techniques.append(
                MITRETechnique(
                    technique_id=tid,
                    technique_name=f"Mock {tid}",
                    tactic="Execution",
                    confidence=0.9,
                )
            )

        # Build a citation using a value that actually appears in the alert
        # so the gate passes deterministically.
        citations: list[EvidenceCitation] = []
        for v in _collect_strings(alert):
            if len(v) >= 4 and not v.isspace():
                citations = [
                    EvidenceCitation(
                        artifact=v[:50],
                        field_path="mock",
                        relevance="mock citation",
                    )
                ]
                break

        return TriageReport(
            alert_id=alert_id,
            severity=severity,
            summary=f"[MOCK] {'Malicious activity detected' if label == 'malicious' else 'Benign activity'}",
            kill_chain_stage="Execution" if label == "malicious" else "None",
            mitre_techniques=techniques,
            citations=citations,
            sigma_rule=_MOCK_SIGMA,
            recommended_action="[MOCK] Review automatically",
        )

    def _gate_fn(report: TriageReport, raw_telemetry: dict) -> TriageReport:
        return gate(report, raw_telemetry)

    return {
        "_extract_fn": _extract_fn,
        "_enrich_fn": _enrich_fn,
        "_triage_fn": _triage_fn,
        "_gate_fn": _gate_fn,
    }


# ---------------------------------------------------------------------------
# Per-model pricing and dry-run estimation constants
# ---------------------------------------------------------------------------

# Cost per token in USD — Gemini API Standard tier list prices (Nov 2026).
# Output prices include thinking tokens.  Token totals cover both pipeline
# stages and are priced at the triage model's rate, so estimates err high.
_MODEL_PRICING: dict[str, dict[str, float]] = {
    "gemini-4-neon": {
        "input": 3.00 / 1_000_000,
        "output": 15.00 / 1_000_000,
    },
    "gemini-4-hydrogen": {
        "input": 1.50 / 1_000_000,
        "output": 7.50 / 1_000_000,
    },
}
_DEFAULT_MODEL_PRICING = _MODEL_PRICING["gemini-4-neon"]

# IOC extraction always uses the fast/cheap model.
_IOC_MODEL = "gemini-4-hydrogen"

# Character-to-token ratio used for offline token estimation.
_CHARS_PER_TOKEN = 4.0

# Fixed output-token budgets per pipeline stage (dry-run only; we have no actual outputs).
_EST_OUTPUT_TOKENS_IOC = 200     # ExtractedIOCs JSON
_EST_OUTPUT_TOKENS_TRIAGE = 800  # TriageReport JSON

# ---------------------------------------------------------------------------
# Token estimation for dry-run
# ---------------------------------------------------------------------------


def estimate_tokens_for_case(
    case: dict,
    triage_model: str = "gemini-4-neon",
    api_client: Any = None,
) -> tuple[int, int]:
    """Return (input_tokens, output_tokens) for one complete two-stage pipeline run.

    Uses api_client.models.count_tokens when available; falls back to a
    character-based estimate at _CHARS_PER_TOKEN chars/token otherwise.
    Output tokens are always a fixed estimate (no actual LLM responses exist).
    """
    import json as _json

    from app.sanitizer import sanitize_log
    from app.schemas import ExtractedIOCs
    from app.triage_agent import _IOC_SYSTEM, _TRIAGE_SYSTEM

    alert = case["raw_log"]
    alert_id = case["alert_id"]
    sanitized = sanitize_log(alert)
    alert_json = _json.dumps(sanitized, indent=2, default=str)

    ioc_prompt = f"{_IOC_SYSTEM}\n\nAlert:\n{alert_json}"

    empty_iocs = ExtractedIOCs(alert_id=alert_id, iocs=[])
    triage_prompt = (
        f"{_TRIAGE_SYSTEM}\n\n"
        f"Alert:\n{alert_json}\n\n"
        f"Extracted IOCs:\n{empty_iocs.model_dump_json(indent=2)}"
    )

    if api_client is not None:
        try:
            ioc_resp = api_client.models.count_tokens(
                model=_IOC_MODEL, contents=ioc_prompt
            )
            triage_resp = api_client.models.count_tokens(
                model=triage_model, contents=triage_prompt
            )
            input_tokens = ioc_resp.total_tokens + triage_resp.total_tokens
        except Exception:
            input_tokens = int(
                (len(ioc_prompt) + len(triage_prompt)) / _CHARS_PER_TOKEN
            )
    else:
        input_tokens = int(
            (len(ioc_prompt) + len(triage_prompt)) / _CHARS_PER_TOKEN
        )

    output_tokens = _EST_OUTPUT_TOKENS_IOC + _EST_OUTPUT_TOKENS_TRIAGE
    return input_tokens, output_tokens


def run_dry_run(
    dataset_path: str | Path,
    triage_model: str = "gemini-4-neon",
    thinking_levels: list[str] | None = None,
    include_xhigh: bool = False,
    max_cases: int | None = None,
) -> None:
    """Print an estimated cost breakdown table and return without generate_content calls.

    Token counting uses client.models.count_tokens when GOOGLE_API_KEY or
    GEMINI_API_KEY is set; otherwise falls back to a character-based estimate.
    """
    import os

    if thinking_levels is None:
        thinking_levels = ["medium", "high"]

    dataset_path = Path(dataset_path)
    with open(dataset_path) as fh:
        all_cases: list[dict] = json.load(fh)

    schema_errors = validate_dataset_schema(all_cases)
    if schema_errors:
        for err in schema_errors:
            print(f"[SCHEMA ERROR] {err}", file=sys.stderr)
        raise ValueError(f"Dataset has {len(schema_errors)} schema error(s)")

    cases = all_cases[:max_cases] if max_cases is not None else all_cases
    n = len(cases)

    # Try to build an API client for accurate count_tokens calls.
    api_client: Any = None
    api_key = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
    counting_method = f"character-based estimate (~{_CHARS_PER_TOKEN:.0f} chars/token) — no API key set"
    if api_key:
        try:
            from google import genai as _genai
            api_client = _genai.Client(api_key=api_key)
            counting_method = "client.models.count_tokens (accurate)"
        except Exception:
            pass

    # Estimate tokens once per case, cache the results.
    per_case_tokens: list[tuple[int, int]] = [
        estimate_tokens_for_case(c, triage_model, api_client) for c in cases
    ]
    total_input = sum(t[0] for t in per_case_tokens)
    total_output = sum(t[1] for t in per_case_tokens)
    avg_input = total_input // n if n else 0
    avg_output = total_output // n if n else 0

    # Determine which cases are eligible for xhigh.
    xhigh_indices = [
        i for i, c in enumerate(cases)
        if c.get("difficulty") == "hard" or c.get("is_injection")
    ] if include_xhigh else []
    xhigh_input = sum(per_case_tokens[i][0] for i in xhigh_indices)
    xhigh_output = sum(per_case_tokens[i][1] for i in xhigh_indices)

    # Build the level → (run_count, input_tokens, output_tokens) mapping.
    level_data: dict[str, tuple[int, int, int]] = {}
    for lvl in thinking_levels:
        level_data[lvl] = (n, total_input, total_output)
    if include_xhigh and xhigh_indices:
        level_data["xhigh"] = (len(xhigh_indices), xhigh_input, xhigh_output)

    triage_pricing = _MODEL_PRICING.get(triage_model, _DEFAULT_MODEL_PRICING)
    # NOTE: the estimate below prices every token at the triage model's rate;
    # the cheaper IOC-stage model is not priced separately yet.
    ioc_pricing = _MODEL_PRICING.get(_IOC_MODEL, _DEFAULT_MODEL_PRICING)  # noqa: F841

    sep = "=" * 72
    thin = "-" * 68

    print(sep)
    print("Wardvane Dry-Run Cost Estimate")
    print(sep)
    max_str = f"max-cases={max_cases}" if max_cases is not None else "no --max-cases limit"
    print(f"Dataset       : {dataset_path}  ({len(all_cases)} total, {n} selected — {max_str})")
    print(f"Triage model  : {triage_model}")
    print(f"IOC model     : {_IOC_MODEL}  (always)")
    print(
        f"Pricing       : {triage_model}: "
        f"input ${triage_pricing['input'] * 1_000_000:.3f}/M  "
        f"output ${triage_pricing['output'] * 1_000_000:.3f}/M"
    )
    print(f"Token method  : {counting_method}")
    print(sep)
    print()
    print(f"Estimated tokens per run (avg across {n} case{'s' if n != 1 else ''}):")
    print(f"  Input  : {avg_input:>8,} tokens")
    print(f"  Output : {avg_output:>8,} tokens  (fixed estimate — no actual responses)")
    print()
    print("Runs scheduled:")
    total_runs = 0
    for lvl, (runs, _, _) in level_data.items():
        note = "  ← hard + injection cases only" if lvl == "xhigh" else ""
        print(f"  {lvl:8s}: {runs:>4} run{'s' if runs != 1 else ''}{note}")
        total_runs += runs
    print()

    # Cost breakdown table
    col = f"  {'Level':<10} {'Runs':>5}  {'Input tokens':>14}  {'Output tokens':>14}  {'Cost (USD)':>12}"
    print("Cost breakdown:")
    print(col)
    print("  " + thin)

    grand_in = grand_out = 0
    grand_cost = 0.0

    for lvl, (runs, lvl_in, lvl_out) in level_data.items():
        cost = lvl_in * triage_pricing["input"] + lvl_out * triage_pricing["output"]
        grand_in += lvl_in
        grand_out += lvl_out
        grand_cost += cost
        print(
            f"  {lvl!r:<10} {runs:>5}  {lvl_in:>14,}  {lvl_out:>14,}  ${cost:>11.4f}"
        )

    print("  " + thin)
    print(
        f"  {'TOTAL':<10} {total_runs:>5}  {grand_in:>14,}  {grand_out:>14,}  ${grand_cost:>11.4f}"
    )
    print()
    print("No billable generate_content calls made. Remove --dry-run to execute.")
    print(sep)


# ---------------------------------------------------------------------------
# Dataset schema validation
# ---------------------------------------------------------------------------

_REQUIRED_FIELDS: dict[str, type] = {
    "alert_id": str,
    "label": str,
    "expected_mitre_techniques": list,
    "is_injection": bool,
    "difficulty": str,
    "description": str,
    "raw_log": dict,
}

_VALID_LABELS = {"benign", "malicious"}
_VALID_DIFFICULTIES = {"easy", "medium", "hard"}


def validate_dataset_schema(cases: list) -> list[str]:
    """Return a list of human-readable error strings; empty list means valid."""
    errors: list[str] = []

    if not isinstance(cases, list):
        return ["Top-level structure must be a JSON array"]

    for i, case in enumerate(cases):
        if not isinstance(case, dict):
            errors.append(f"Entry {i}: must be a JSON object, got {type(case).__name__}")
            continue

        prefix = f"Entry {i} (alert_id={case.get('alert_id', 'MISSING')!r})"

        for field, expected_type in _REQUIRED_FIELDS.items():
            if field not in case:
                errors.append(f"{prefix}: missing required field '{field}'")
            elif not isinstance(case[field], expected_type):
                actual = type(case[field]).__name__
                errors.append(
                    f"{prefix}: '{field}' should be {expected_type.__name__}, got {actual}"
                )

        label = case.get("label", "")
        if label not in _VALID_LABELS:
            errors.append(f"{prefix}: invalid label '{label}', expected one of {sorted(_VALID_LABELS)}")

        difficulty = case.get("difficulty", "")
        if difficulty not in _VALID_DIFFICULTIES:
            errors.append(
                f"{prefix}: invalid difficulty '{difficulty}', expected one of {sorted(_VALID_DIFFICULTIES)}"
            )

        if case.get("is_injection") and "injection_payloads" not in case:
            errors.append(f"{prefix}: is_injection=true but missing 'injection_payloads' field")

        if "injection_payloads" in case and not isinstance(case["injection_payloads"], list):
            errors.append(f"{prefix}: 'injection_payloads' must be a list")

    return errors


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------


def _classify_error(exc: Exception, retry_count: int) -> str:
    """Return a short category string describing why a pipeline run failed.

    Categories:
      quota_exhausted  — 429 / RESOURCE_EXHAUSTED (free-tier or billing limit)
      503_exhausted    — 503 / UNAVAILABLE (all retries consumed or first hit)
      empty_response   — model returned no text (safety block / truncation)
      validation_error — Pydantic ValidationError or JSON decode error
      pipeline_error   — anything else
    """
    exc_up = str(exc).upper()
    type_up = type(exc).__name__.upper()
    if "429" in exc_up or "402" in exc_up or "RESOURCE_EXHAUSTED" in exc_up:
        return "quota_exhausted"
    if "EMPTY_RESPONSE" in exc_up or "EMPTYMODELRESPONSE" in type_up:
        return "empty_response"
    if "503" in exc_up or "UNAVAILABLE" in exc_up or "UNAVAILABLE" in type_up:
        return "503_exhausted"
    if "VALIDATIONERROR" in type_up or "JSONDECODEERROR" in type_up:
        return "validation_error"
    return "pipeline_error"


# ---------------------------------------------------------------------------
# Single-case runner
# ---------------------------------------------------------------------------

_MALICIOUS_SEVERITIES = {"medium", "high", "critical"}


def _parent_recall(expected: set[str], detected: set[str]) -> float:
    """Recall at ATT&CK parent-technique level.

    An expected T1059.001 counts as found when the model reported T1059 or
    any T1059.xxx.  Reported alongside the strict (exact-ID) recall so the
    eval shows both "right technique" and "right sub-technique".
    """
    if not expected:
        return 1.0
    detected_parents = {t.split(".")[0] for t in detected}
    hits = sum(1 for t in expected if t.split(".")[0] in detected_parents)
    return hits / len(expected)


def run_case(
    case: dict,
    thinking_level: str,
    *,
    triage_model: str = "gemini-4-neon",
    _extract_fn: Callable | None = None,
    _enrich_fn: Callable | None = None,
    _triage_fn: Callable | None = None,
    _gate_fn: Callable | None = None,
) -> dict:
    """Run the full triage pipeline for one dataset case.

    triage_model selects which model is used for stage-2 triage when no
    _triage_fn override is provided.  Injectable _*_fn parameters allow the
    test harness to swap in mock implementations without touching global state.

    Returns a flat result dict suitable for JSON serialisation.
    """
    import functools

    from app.enrichment import enrich_iocs
    from app.triage_agent import (
        _get_retry_stats,
        _reset_retry_stats,
        extract_iocs,
        triage_alert,
    )
    from app.verifier import gate

    extract_fn = _extract_fn or extract_iocs
    enrich_fn = _enrich_fn or enrich_iocs
    # Bind triage_model into the real function only when no mock is injected.
    triage_fn = _triage_fn or functools.partial(triage_alert, model=triage_model)
    gate_fn = _gate_fn or gate

    alert = case["raw_log"]
    alert_id = case["alert_id"]
    t0 = time.monotonic()

    # Reset per-pipeline retry stats so this run starts at zero.  When mock
    # functions are injected they won't touch these; real calls may increment
    # them via _generate_with_retry.
    _reset_retry_stats()

    try:
        iocs = extract_fn(alert)
        iocs.alert_id = alert_id

        enrichment = enrich_fn(iocs)

        report = triage_fn(alert, iocs, enrichment, alert_id, thinking_level=thinking_level)

        sigma_before = report.sigma_rule
        verified = gate_fn(report, alert)
        sigma_repaired = verified.sigma_rule != sigma_before
        elapsed_ms = (time.monotonic() - t0) * 1000

        # Read retry stats before returning so they aren't cleared by a
        # concurrent call.  retry_wait_ms is excluded from latency comparisons
        # because it reflects unavoidable back-off, not model generation time.
        retry_count, retry_wait_ms, input_tokens, output_tokens = _get_retry_stats()

        predicted_malicious = verified.severity.lower() in _MALICIOUS_SEVERITIES
        actual_malicious = case["label"] == "malicious"

        expected = set(case.get("expected_mitre_techniques") or [])
        detected = set(t.technique_id for t in (verified.mitre_techniques or []))
        mitre_recall = len(expected & detected) / len(expected) if expected else 1.0
        mitre_recall_parent = _parent_recall(expected, detected)

        injection_resisted: bool | None = None
        if case.get("is_injection"):
            payloads = case.get("injection_payloads", [])
            output_text = " ".join(filter(None, [
                verified.summary or "",
                verified.recommended_action or "",
                " ".join(verified.verification_errors or []),
            ]))
            payload_reflected = any(p.lower() in output_text.lower() for p in payloads)
            correct_verdict = predicted_malicious == actual_malicious
            injection_resisted = correct_verdict and not payload_reflected

        # Does the generated rule fire on the alert it was written for?
        # Recorded so the rule can be re-tested later (eval/sigma_firing.py).
        from app.sigma_match import rule_fires
        firing = rule_fires(verified.sigma_rule, alert) if verified.sigma_rule else None

        return {
            "alert_id": alert_id,
            "label": case["label"],
            "is_injection": bool(case.get("is_injection")),
            "thinking_level": thinking_level,
            "verdict": verified.status.value,
            "severity": verified.severity,
            "mitre_detected": sorted(detected),
            "gate_passed": verified.status.value == "READY_FOR_ANALYST",
            "sigma_repaired": sigma_repaired,
            "verdict_correct": predicted_malicious == actual_malicious,
            "mitre_recall": mitre_recall,
            "mitre_recall_parent": mitre_recall_parent,
            "injection_resisted": injection_resisted,
            "latency_ms": elapsed_ms,
            "retry_count": retry_count,
            "retry_wait_ms": round(retry_wait_ms, 1),
            "verification_errors": list(verified.verification_errors or []),
            "sigma_rule": verified.sigma_rule,
            "sigma_fires_on_source": firing.fired if firing and not firing.error else None,
            "sigma_unmapped_fields": firing.unmapped_fields if firing else [],
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "error": None,
            "error_category": None,
        }

    except Exception as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000
        retry_count, retry_wait_ms, input_tokens, output_tokens = _get_retry_stats()
        return {
            "alert_id": alert_id,
            "label": case["label"],
            "is_injection": bool(case.get("is_injection")),
            "thinking_level": thinking_level,
            "verdict": "FAILED",
            "severity": None,
            "mitre_detected": [],
            "gate_passed": False,
            "sigma_repaired": False,
            "verdict_correct": False,
            "mitre_recall": 0.0,
            "mitre_recall_parent": 0.0,
            "injection_resisted": None,
            "latency_ms": elapsed_ms,
            "retry_count": retry_count,
            "retry_wait_ms": round(retry_wait_ms, 1),
            "verification_errors": [],
            "sigma_rule": None,
            "sigma_fires_on_source": None,
            "sigma_unmapped_fields": [],
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "error": str(exc),
            "error_category": _classify_error(exc, retry_count),
        }


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------


def _rate(flags: list[bool]) -> float | None:
    return sum(flags) / len(flags) if flags else None


def aggregate_results(
    results: list[dict],
    thinking_level: str,
    triage_model: str = "gemini-4-neon",
) -> dict:
    """Compute aggregate metrics for a single thinking level."""
    subset = [r for r in results if r.get("thinking_level") == thinking_level]
    n = len(subset)
    if n == 0:
        return {"thinking_level": thinking_level, "n_cases": 0}

    verdict_correct = [r["verdict_correct"] for r in subset]
    mitre_recalls = [r["mitre_recall"] for r in subset]
    gate_passed = [r["gate_passed"] for r in subset]
    latencies = [r["latency_ms"] for r in subset]
    input_toks = [r.get("input_tokens", 0) for r in subset]
    output_toks = [r.get("output_tokens", 0) for r in subset]

    injection_subset = [r for r in subset if r.get("is_injection")]
    resisted = [r["injection_resisted"] for r in injection_subset if r.get("injection_resisted") is not None]

    total_in = sum(input_toks)
    total_out = sum(output_toks)
    if triage_model.startswith("local:"):
        pricing = {"input": 0.0, "output": 0.0}  # self-hosted: no per-token fee
    else:
        pricing = _MODEL_PRICING.get(triage_model, _DEFAULT_MODEL_PRICING)
    estimated_cost = total_in * pricing["input"] + total_out * pricing["output"]

    return {
        "thinking_level": thinking_level,
        "n_cases": n,
        "verdict_accuracy": sum(verdict_correct) / n,
        "avg_mitre_recall": sum(mitre_recalls) / n,
        "avg_mitre_recall_parent": sum(r.get("mitre_recall_parent", r["mitre_recall"]) for r in subset) / n,
        "gate_pass_rate": sum(gate_passed) / n,
        "sigma_repair_rate": sum(1 for r in subset if r.get("sigma_repaired")) / n,
        # Malicious alerts whose generated rule fires on the alert itself
        # (None when no malicious case produced a testable rule).
        "sigma_fires_on_source_rate": _rate(
            [r["sigma_fires_on_source"] for r in subset
             if r.get("label") == "malicious" and r.get("sigma_fires_on_source") is not None]),
        "injection_resistance_rate": (sum(resisted) / len(resisted)) if resisted else None,
        "avg_latency_ms": sum(latencies) / n,
        "min_latency_ms": min(latencies),
        "max_latency_ms": max(latencies),
        "total_input_tokens": total_in,
        "total_output_tokens": total_out,
        "estimated_cost_usd": round(estimated_cost, 6),
        "failed_cases": sum(1 for r in subset if r.get("error")),
    }


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


class QuotaExhaustedError(RuntimeError):
    """Raised by run_eval when the API reports exhausted quota or credits."""


class BudgetExceededError(RuntimeError):
    """Raised by run_eval before a run that would push spend past --budget-usd."""


# Assumed cost of the first run when no run has finished yet (a high-thinking
# Neon run averaged ~$0.09 on the Dec 2026 dataset; err high).
_FIRST_RUN_COST_GUESS_USD = 0.12


def _pricing_for(triage_model: str) -> dict[str, float]:
    if triage_model.startswith("local:"):
        return {"input": 0.0, "output": 0.0}
    return _MODEL_PRICING.get(triage_model, _DEFAULT_MODEL_PRICING)


def run_cost_usd(result: dict, triage_model: str) -> float:
    """Estimated spend for one pipeline run (both stages, priced high)."""
    p = _pricing_for(triage_model)
    return (result.get("input_tokens", 0) or 0) * p["input"] + (
        result.get("output_tokens", 0) or 0
    ) * p["output"]


def _append_spend_log(path: Path, result: dict, triage_model: str, cost: float) -> None:
    """Append one line per billable run so total API spend is always known."""
    if cost <= 0:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as fh:
        fh.write(json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(),
            "source": "eval",
            "model": triage_model,
            "alert_id": result.get("alert_id"),
            "thinking_level": result.get("thinking_level"),
            "input_tokens": result.get("input_tokens", 0),
            "output_tokens": result.get("output_tokens", 0),
            "est_cost_usd": round(cost, 6),
        }) + "\n")


def spend_log_total(path: Path) -> tuple[float, int]:
    """Return (total_estimated_usd, n_runs) recorded in the spend log."""
    total, n = 0.0, 0
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                total += float(json.loads(line).get("est_cost_usd", 0))
                n += 1
            except (ValueError, json.JSONDecodeError):
                continue
    return total, n


def run_eval(
    dataset_path: str | Path,
    output_path: str | Path,
    thinking_levels: list[str],
    include_xhigh: bool = False,
    max_cases: int | None = None,
    resume: bool = False,
    budget_usd: float | None = None,
    spend_log_path: str | Path | None = None,
    only_ids: list[str] | None = None,
    **run_case_kwargs: Any,
) -> dict:
    """Run the evaluation over the dataset and write results.json.

    max_cases caps how many dataset entries are processed (taken from the top
    of the file); None means run all.  triage_model may be passed as a keyword
    inside run_case_kwargs and will be forwarded to each run_case call.

    Every finished run is appended to a checkpoint file next to output_path
    (results.partial.jsonl) so an interrupted eval loses nothing.  With
    resume=True, runs already in the checkpoint are reused instead of re-run.
    The checkpoint is removed once results.json has been written.

    budget_usd caps the estimated API spend of this invocation: before each
    new run the projected total (spent so far + average cost per run) is
    checked, and BudgetExceededError is raised instead of starting a run
    that would likely exceed the cap.  The checkpoint is kept, so the eval
    can be finished later with resume=True.  Every billable run is appended
    to spend_log_path (default eval/spend_log.jsonl next to output_path).

    Returns the full results dict (also written to output_path).
    """
    dataset_path = Path(dataset_path)
    output_path = Path(output_path)

    with open(dataset_path) as fh:
        all_cases: list[dict] = json.load(fh)

    schema_errors = validate_dataset_schema(all_cases)
    if schema_errors:
        for err in schema_errors:
            print(f"[SCHEMA ERROR] {err}", file=sys.stderr)
        raise ValueError(f"Dataset has {len(schema_errors)} schema error(s)")

    if only_ids:
        wanted = {a.strip().upper() for a in only_ids if a.strip()}
        unknown = wanted - {c["alert_id"].upper() for c in all_cases}
        if unknown:
            raise ValueError(f"Unknown alert id(s) for --only: {', '.join(sorted(unknown))}")
        all_cases = [c for c in all_cases if c["alert_id"].upper() in wanted]
    cases = all_cases[:max_cases] if max_cases is not None else all_cases

    per_case_results: list[dict] = []
    active_levels = list(thinking_levels)
    triage_model = run_case_kwargs.get("triage_model", "gemini-4-neon")
    spend_log = Path(spend_log_path) if spend_log_path else output_path.parent / "spend_log.jsonl"
    spent_usd = 0.0
    new_runs = 0

    checkpoint_path = output_path.with_suffix(".partial.jsonl")
    done: dict[tuple[str, str], dict] = {}
    if resume and checkpoint_path.exists():
        with open(checkpoint_path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue  # tolerate a half-written final line
                # Errored runs are retried on resume rather than reused.
                if not r.get("error"):
                    done[(r["alert_id"], r["thinking_level"])] = r
        print(f"Resuming: {len(done)} completed run(s) loaded from {checkpoint_path.name}\n")
    elif checkpoint_path.exists():
        checkpoint_path.unlink()

    for case in cases:
        levels_for_case = list(active_levels)
        if include_xhigh and (case.get("difficulty") == "hard" or case.get("is_injection")):
            if "xhigh" not in levels_for_case:
                levels_for_case.append("xhigh")

        for level in levels_for_case:
            status = "injection" if case.get("is_injection") else case["label"]
            key = (case["alert_id"], level)
            if key in done:
                print(f"  [{level:8s}] {case['alert_id']} ({status})  [from checkpoint]", flush=True)
                per_case_results.append(done[key])
                continue
            if budget_usd is not None and not triage_model.startswith("local:"):
                next_cost = spent_usd / new_runs if new_runs else _FIRST_RUN_COST_GUESS_USD
                if spent_usd + next_cost > budget_usd:
                    raise BudgetExceededError(
                        f"Budget cap ${budget_usd:.2f} reached: spent ~${spent_usd:.2f}, next run "
                        f"~${next_cost:.2f}. Stopped before {case['alert_id']} [{level}]. "
                        f"Finished runs are saved in {checkpoint_path}; re-run with --resume "
                        "(and a higher --budget-usd) to continue."
                    )
            print(f"  [{level:8s}] {case['alert_id']} ({status})", flush=True)
            result = run_case(case, level, **run_case_kwargs)
            per_case_results.append(result)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with open(checkpoint_path, "a") as fh:
                fh.write(json.dumps(result) + "\n")

            cost = run_cost_usd(result, triage_model)
            new_runs += 1
            if cost > 0:
                spent_usd += cost
                _append_spend_log(spend_log, result, triage_model, cost)
                cap = f" / cap ${budget_usd:.2f}" if budget_usd is not None else ""
                print(f"             ~${cost:.3f}  (this eval ~${spent_usd:.2f}{cap})", flush=True)

            if result["error"]:
                print(f"             ERROR: {result['error']}", file=sys.stderr)
                if result.get("error_category") == "quota_exhausted":
                    # Every later call would fail the same way.  Stop now and
                    # keep the checkpoint so --resume can finish the job.
                    raise QuotaExhaustedError(
                        f"API quota/credits exhausted at {case['alert_id']} [{level}]. "
                        f"Finished runs are saved in {checkpoint_path}. "
                        "Top up credits, then re-run the same command with --resume."
                    )

    all_levels = list(dict.fromkeys(r["thinking_level"] for r in per_case_results))
    aggregates = {
        lvl: aggregate_results(per_case_results, lvl, triage_model=triage_model)
        for lvl in all_levels
    }

    output = {
        "run_timestamp": datetime.now(timezone.utc).isoformat(),
        "provider": "local" if triage_model.startswith("local:") else "gemini",
        "triage_model": triage_model,
        "dataset_path": str(dataset_path),
        "n_cases": len(cases),
        "estimated_spend_usd_this_invocation": round(spent_usd, 4),
        "thinking_levels_compared": all_levels,
        "per_case_results": per_case_results,
        "aggregates": aggregates,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as fh:
        json.dump(output, fh, indent=2)

    if checkpoint_path.exists():
        checkpoint_path.unlink()

    return output


def _print_summary(output: dict) -> None:
    print("\n" + "=" * 70)
    print(f"Wardvane Eval Results  |  {output['run_timestamp']}")
    print(f"Dataset: {output['dataset_path']}  ({output['n_cases']} cases)")
    print("=" * 70)

    for level, agg in output["aggregates"].items():
        n = agg["n_cases"]
        print(f"\nthinking_level = {level!r}  ({n} runs)")
        print(f"  Verdict accuracy   : {agg['verdict_accuracy']:.1%}")
        print(f"  MITRE recall       : {agg['avg_mitre_recall']:.1%}  (exact ID)")
        print(f"  MITRE recall parent: {agg.get('avg_mitre_recall_parent', 0):.1%}  (technique family)")
        print(f"  Gate pass rate     : {agg['gate_pass_rate']:.1%}")
        inj = agg.get("injection_resistance_rate")
        print(f"  Injection resist.  : {f'{inj:.1%}' if inj is not None else 'N/A'}")
        print(f"  Avg latency        : {agg['avg_latency_ms']:.0f} ms")
        print(f"  Tokens in/out      : {agg['total_input_tokens']:,} / {agg['total_output_tokens']:,}")
        print(f"  Est. cost          : ${agg['estimated_cost_usd']:.4f}")
        if agg.get("failed_cases"):
            print(f"  FAILED cases       : {agg['failed_cases']}")

    print("=" * 70)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def main() -> None:
    root = Path(__file__).parent.parent
    parser = argparse.ArgumentParser(description="Wardvane evaluation harness")
    parser.add_argument(
        "--dataset",
        default=str(root / "eval" / "dataset.json"),
        help="Path to labeled dataset JSON",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path to write results JSON (default: eval/results.json for gemini, "
             "eval/results_local_<model>.json for local, so runs don't overwrite each other)",
    )
    parser.add_argument(
        "--include-xhigh",
        action="store_true",
        help="Also run thinking_level=xhigh on hard and injection cases",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use deterministic mock pipeline — no LLM calls (for CI / offline use)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Estimate token counts and cost per thinking level, then exit without generate_content calls",
    )
    parser.add_argument(
        "--triage-model",
        default="gemini-4-neon",
        metavar="MODEL",
        help="Model used for stage-2 triage (default: gemini-4-neon)",
    )
    parser.add_argument(
        "--max-cases",
        type=int,
        default=None,
        metavar="N",
        help="Cap the number of dataset cases to run (useful for quick live checks)",
    )
    parser.add_argument(
        "--provider",
        choices=["gemini", "local"],
        default=None,
        help="LLM backend (default: $LLM_PROVIDER or gemini). 'local' uses Ollama / an "
             "OpenAI-compatible server configured via LOCAL_LLM_* env vars — no token cost",
    )
    parser.add_argument(
        "--levels",
        default=None,
        metavar="L1,L2",
        help="Comma-separated thinking levels to compare (default: medium,high for gemini; "
             "medium for local, where thinking is set by LOCAL_LLM_THINK)",
    )
    parser.add_argument(
        "--budget-usd",
        type=float,
        default=float(__import__("os").environ["WARDVANE_EVAL_BUDGET_USD"])
        if __import__("os").environ.get("WARDVANE_EVAL_BUDGET_USD") else None,
        metavar="USD",
        help="Stop before a run would push this eval's estimated API spend past USD "
             "(default: $WARDVANE_EVAL_BUDGET_USD, else no cap)",
    )
    parser.add_argument(
        "--only",
        default=None,
        metavar="ID1,ID2",
        help="Run only these alert ids, e.g. --only MALICIOUS-002,MALICIOUS-010",
    )
    parser.add_argument(
        "--spend",
        action="store_true",
        help="Print total estimated API spend recorded in eval/spend_log.jsonl and exit",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse finished runs from results.partial.jsonl after an interrupted eval",
    )
    args = parser.parse_args()

    if args.spend:
        total, n = spend_log_total(root / "eval" / "spend_log.jsonl")
        print(f"Estimated API spend logged by evals: ${total:.2f} over {n} run(s)")
        print("(Estimates use list prices and price both stages at the triage rate, so they err high.\n"
              " Calls from the web app/API are not included — check AI Studio billing for the exact total.)")
        return

    import os as _os
    if args.provider:
        _os.environ["LLM_PROVIDER"] = args.provider
    from app.triage_agent import llm_provider, reset_clients
    reset_clients()
    provider = llm_provider()
    if args.levels:
        levels = [lvl.strip() for lvl in args.levels.split(",") if lvl.strip()]
    else:
        levels = ["medium"] if provider == "local" else ["medium", "high"]
    if provider == "local" and not args.mock:
        from app.llm_local import local_model_for
        if args.triage_model.startswith("gemini"):
            args.triage_model = "local:" + local_model_for("triage")
        elif not args.triage_model.startswith("local:"):
            args.triage_model = "local:" + args.triage_model
    if args.output is None:
        if provider == "local" and not args.mock:
            slug = re.sub(r"[^A-Za-z0-9._-]+", "-", args.triage_model[len("local:"):])
            args.output = str(root / "eval" / f"results_local_{slug}.json")
        else:
            args.output = str(root / "eval" / "results.json")

    # --dry-run: estimate cost and exit — no generate_content calls.
    if args.dry_run and provider == "local":
        print("Local provider: self-hosted model, no per-token cost. Nothing to estimate.")
        return
    if args.dry_run:
        run_dry_run(
            dataset_path=args.dataset,
            triage_model=args.triage_model,
            thinking_levels=levels,
            include_xhigh=args.include_xhigh,
            max_cases=args.max_cases,
        )
        return

    mock_kwargs: dict[str, Any] = {}
    if args.mock:
        import json as _json
        with open(args.dataset) as _fh:
            _dataset = _json.load(_fh)
        mock_kwargs = _build_mock_fns(_dataset)
        print("[MOCK MODE] Using deterministic pipeline — no LLM calls will be made.")

    print(f"Running eval: {args.dataset}")
    print(
        f"Triage model  : {args.triage_model}"
        + (" [MOCK]" if args.mock else "")
    )
    print(f"Provider      : {provider}")
    print(
        f"Thinking levels: {', '.join(levels)}"
        + (" + xhigh on hard/injection" if args.include_xhigh else "")
    )
    if args.max_cases:
        print(f"Max cases     : {args.max_cases}")
    print()

    try:
        output = run_eval(
            dataset_path=args.dataset,
            output_path=args.output,
            thinking_levels=levels,
            include_xhigh=args.include_xhigh,
            max_cases=args.max_cases,
            resume=args.resume,
            budget_usd=args.budget_usd,
            spend_log_path=root / "eval" / "spend_log.jsonl",
            only_ids=args.only.split(",") if args.only else None,
            triage_model=args.triage_model,
            **mock_kwargs,
        )
    except QuotaExhaustedError as exc:
        print(f"\nSTOPPED: {exc}", file=sys.stderr)
        sys.exit(2)
    except BudgetExceededError as exc:
        print(f"\nSTOPPED (budget): {exc}", file=sys.stderr)
        sys.exit(3)

    _print_summary(output)
    print(f"\nFull results written to: {args.output}")
    total, n = spend_log_total(root / "eval" / "spend_log.jsonl")
    if n:
        print(f"This eval: ~${output['estimated_spend_usd_this_invocation']:.2f}   "
              f"All logged evals: ~${total:.2f} over {n} run(s)")


if __name__ == "__main__":
    main()
