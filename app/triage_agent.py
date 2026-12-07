"""
Two-stage triage pipeline:
  Stage 1 (gemini-4-hydrogen, thinking_level="low")
        — fast, low-cost IOC extraction from the sanitized alert
  Stage 2 (gemini-4-neon, thinking_level="high")
        — deep kill-chain analysis, MITRE ATT&CK mapping, Sigma rule generation,
          informed by the enrichment bundle produced between stages 1 and 2
"""
from __future__ import annotations

import json
import logging
import os
import random
import time
from typing import Any

from google import genai
from google.genai import types

from app.enrichment import EnrichmentBundle
from app.sanitizer import sanitize_log
from app.llm_local import LocalLLMClient, local_model_for
from app.schemas import ExtractedIOCs, TriageDraft, TriageReport
from app.sigma_render import render_sigma

logger = logging.getLogger(__name__)

# Lazily initialised on first use so that importing this module during tests
# (where GOOGLE_API_KEY is absent) does not raise immediately.
_client: genai.Client | None = None
_local_client: LocalLLMClient | None = None

# Default cloud models.
GEMINI_IOC_MODEL = "gemini-4-hydrogen"
GEMINI_TRIAGE_MODEL = "gemini-4-neon"


_PROVIDERS = ("gemini", "local", "replay")


def llm_provider() -> str:
    """Active LLM backend.

    gemini  Google Gemini API (default)
    local   Ollama / vLLM / LM Studio
    replay  recorded Gemini output for known alerts — no key, no cost (app.llm_replay)
    """
    provider = (os.environ.get("LLM_PROVIDER") or "gemini").strip().lower()
    if provider not in _PROVIDERS:
        raise ValueError(f"LLM_PROVIDER must be one of {', '.join(_PROVIDERS)}; got {provider!r}")
    return provider


def reset_clients() -> None:
    """Drop cached clients so provider/env changes take effect (eval + tests)."""
    global _client, _local_client
    _client = None
    _local_client = None


# Per-request HTTP timeout.  Without one, a single stalled connection (for
# example after the laptop sleeps mid-request) blocks the pipeline forever.
# Override with WARDVANE_LLM_TIMEOUT_S; high-thinking calls can take minutes.
_DEFAULT_LLM_TIMEOUT_S = 300


def _llm_timeout_ms() -> int:
    raw = os.environ.get("WARDVANE_LLM_TIMEOUT_S", "")
    try:
        seconds = float(raw) if raw else _DEFAULT_LLM_TIMEOUT_S
    except ValueError:
        seconds = _DEFAULT_LLM_TIMEOUT_S
    return int(max(seconds, 1) * 1000)


def _get_client() -> Any:
    global _client, _local_client
    if llm_provider() == "replay":
        from app.llm_replay import ReplayClient
        return ReplayClient()
    if llm_provider() == "local":
        if _local_client is None:
            _local_client = LocalLLMClient()
        return _local_client
    if _client is None:
        api_key = os.environ.get("GOOGLE_API_KEY") or None
        _client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(timeout=_llm_timeout_ms()),
        )
    return _client


# ---------------------------------------------------------------------------
# Retry helper — exponential backoff + jitter on transient 503/UNAVAILABLE
# ---------------------------------------------------------------------------

_RETRY_MAX_ATTEMPTS = 4    # up to 4 retries (5 total attempts)
_RETRY_BASE_DELAY   = 1.5  # seconds for attempt 0
_RETRY_MULTIPLIER   = 2.0  # exponential growth factor
_RETRY_JITTER       = 0.5  # max random jitter added per attempt (seconds)
_RETRY_CAP          = 30.0 # hard ceiling on any single sleep (seconds)

# Per-call retry statistics written by _generate_with_retry and read by
# run_case in the eval harness.  Single-threaded; reset before each pipeline.
_pipeline_retry_stats: dict[str, Any] = {
    "count": 0,
    "sleep_ms": 0.0,
    "input_tokens": 0,
    "output_tokens": 0,
}


def _reset_retry_stats() -> None:
    """Zero the per-pipeline retry counters before a new pipeline run."""
    _pipeline_retry_stats["count"] = 0
    _pipeline_retry_stats["sleep_ms"] = 0.0
    _pipeline_retry_stats["input_tokens"] = 0
    _pipeline_retry_stats["output_tokens"] = 0


def _get_retry_stats() -> tuple[int, float, int, int]:
    """Return (retry_count, total_sleep_ms, input_tokens, output_tokens) since last reset."""
    return (
        _pipeline_retry_stats["count"],
        float(_pipeline_retry_stats["sleep_ms"]),
        int(_pipeline_retry_stats["input_tokens"]),
        int(_pipeline_retry_stats["output_tokens"]),
    )


def _accumulate_token_usage(response: Any) -> None:
    """Add token counts from a GenerateContentResponse into _pipeline_retry_stats.

    Reads usage_metadata.prompt_token_count (input) and
    candidates_token_count + thoughts_token_count (output).  All fields are
    optional — missing or None values are treated as zero.  Any unexpected
    attribute error is silently ignored so a bad response never breaks a run.
    """
    try:
        meta = response.usage_metadata
        if meta is None:
            return
        prompt_tokens = getattr(meta, "prompt_token_count", 0) or 0
        candidates_tokens = getattr(meta, "candidates_token_count", 0) or 0
        thoughts_tokens = getattr(meta, "thoughts_token_count", 0) or 0
        _pipeline_retry_stats["input_tokens"] += prompt_tokens
        _pipeline_retry_stats["output_tokens"] += candidates_tokens + thoughts_tokens
    except Exception:
        pass


def _is_transient_503(exc: BaseException) -> bool:
    """Return True when exc looks like a transient 503 / UNAVAILABLE error
    or a request timeout (httpx ReadTimeout / "timed out" messages).

    Checks both the exception type name and the string representation so that
    google.api_core.exceptions.ServiceUnavailable, raw HTTP 503 responses, and
    plain-text "UNAVAILABLE" messages from the google-genai SDK are all caught.
    """
    type_name = type(exc).__name__.upper()
    message   = str(exc).upper()
    is_timeout = "TIMEOUT" in type_name or "TIMED OUT" in message
    if is_timeout and llm_provider() == "local":
        # A self-hosted model that timed out is busy/slow, not flaky: retrying
        # repeats the same multi-minute generation.  Fail fast instead.
        return False
    return (
        "503"         in message
        or "UNAVAILABLE" in message
        or "503"         in type_name
        or "UNAVAILABLE" in type_name
        or "TIMEOUT"     in type_name
        or "TIMED OUT"   in message
        or "DEADLINE_EXCEEDED" in message
    )


class EmptyModelResponse(RuntimeError):
    """The model returned no text (e.g. blocked by a safety filter or cut off)."""


def _empty_response_reason(response: Any) -> str:
    """Best-effort description of why a response carried no text."""
    parts: list[str] = []
    try:
        feedback = getattr(response, "prompt_feedback", None)
        block = getattr(feedback, "block_reason", None) if feedback else None
        if block:
            parts.append(f"prompt_block_reason={getattr(block, 'name', block)}")
        candidates = getattr(response, "candidates", None) or []
        if candidates:
            finish = getattr(candidates[0], "finish_reason", None)
            if finish:
                parts.append(f"finish_reason={getattr(finish, 'name', finish)}")
        else:
            parts.append("no candidates")
    except Exception:
        pass
    return ", ".join(parts) or "unknown reason"


_EMPTY_RESPONSE_RETRIES = 1  # one extra attempt; a repeat empty reply is raised


def _generate_with_retry(client: genai.Client, **kwargs: Any) -> Any:
    """Call client.models.generate_content(**kwargs) with exponential backoff.

    Retries up to _RETRY_MAX_ATTEMPTS times when _is_transient_503 is True.
    Non-transient exceptions are re-raised immediately.

    Retry and token statistics are accumulated into _pipeline_retry_stats so
    the eval harness can surface them without changing public function signatures.
    """
    model = kwargs.get("model", "unknown")
    empty_retries = 0
    for attempt in range(_RETRY_MAX_ATTEMPTS + 1):
        try:
            response = client.models.generate_content(**kwargs)
            _accumulate_token_usage(response)
            if getattr(response, "text", None) in (None, ""):
                reason = _empty_response_reason(response)
                if empty_retries < _EMPTY_RESPONSE_RETRIES:
                    empty_retries += 1
                    _pipeline_retry_stats["count"] += 1
                    logger.warning(
                        "[empty-response] model=%s returned no text (%s) — retrying once.",
                        model, reason,
                    )
                    continue
                raise EmptyModelResponse(
                    f"EMPTY_RESPONSE from model={model} after {empty_retries + 1} attempt(s): {reason}"
                )
            return response
        except EmptyModelResponse:
            raise
        except Exception as exc:
            if attempt >= _RETRY_MAX_ATTEMPTS:
                logger.error(
                    "[503-exhausted] all %d retries consumed on model=%s — raising.  error: %s",
                    _RETRY_MAX_ATTEMPTS,
                    model,
                    exc,
                )
                raise
            if not _is_transient_503(exc):
                if attempt > 0:
                    logger.warning(
                        "[retry-aborted] non-retryable error after %d retry/retries on model=%s — raising.  error: %s",
                        attempt,
                        model,
                        exc,
                    )
                raise
            delay = min(
                _RETRY_BASE_DELAY * (_RETRY_MULTIPLIER ** attempt)
                + random.uniform(0, _RETRY_JITTER),
                _RETRY_CAP,
            )
            logger.warning(
                "[503-retry %d/%d] UNAVAILABLE on model=%s — sleeping %.2fs before retry.  error: %s",
                attempt + 1,
                _RETRY_MAX_ATTEMPTS,
                model,
                delay,
                exc,
            )
            _pipeline_retry_stats["count"] += 1
            time.sleep(delay)
            _pipeline_retry_stats["sleep_ms"] += delay * 1000

_IOC_SYSTEM = """\
You are a Blue Team SOC analyst specialising in IOC extraction.
Given a sanitized SIEM alert, identify every Indicator of Compromise.
For each IOC set raw_reference to the EXACT verbatim text from the alert
where the value was found."""

_TRIAGE_SYSTEM = """\
You are a senior Blue Team SOC analyst.
Perform a full kill-chain triage of the alert below.

Rules for citations:
  - EvidenceCitation.artifact MUST be a case-sensitive, exact verbatim substring
    present in the alert JSON shown below — do NOT paraphrase, shorten, or
    construct values that do not appear literally in the data.
  - Put only the VALUE in artifact (e.g. 10.0.1.100 or wuauclt.exe) — not the
    field name, quotes or JSON syntax.  The field name goes in field_path.
  - Hallucinated artifacts that are not in the alert will be rejected by a
    deterministic post-processing gate and will cause the report to fail.

Rules for mitre_techniques:
  - Use the most specific ATT&CK sub-technique the evidence supports
    (e.g. T1059.001 PowerShell rather than T1059, T1053.005 Scheduled Task
    rather than T1053).  Fall back to the parent technique only when the
    telemetry does not show which sub-technique applies.

Rules for sigma (structured Sigma detection rule):
  - Fill the structured fields; do NOT write YAML anywhere — the pipeline
    renders the rule itself and validates it with pySigma.
  - Use Sigma taxonomy field names for the chosen logsource (e.g. Image,
    CommandLine, ParentImage for process_creation) and values taken from
    the alert.
  - Selection names: lowercase letters, digits and underscores; the
    condition must reference only those names (e.g. "selection and not
    filter_legit").
  - status should be "experimental" unless you have high confidence.

If threat-intelligence enrichment data is supplied, incorporate it into your
severity assessment and summary but do NOT fabricate reputation scores."""


def _schema_hint(schema: Any) -> str:
    """Schema text appended to prompts for local models.

    Constrained decoding enforces the shape, but smaller models fill fields
    more sensibly when they can also read the schema and its descriptions.
    """
    return (
        "\n\nRespond ONLY with a JSON object matching this JSON schema:\n"
        + json.dumps(schema.model_json_schema(), indent=1)
    )


def extract_iocs(alert: dict) -> ExtractedIOCs:
    """Stage 1: fast IOC extraction (gemini-4-hydrogen, or the local IOC model)."""
    sanitized = sanitize_log(alert)
    prompt = (
        f"{_IOC_SYSTEM}\n\nAlert:\n{json.dumps(sanitized, indent=2, default=str)}"
    )

    local = llm_provider() == "local"
    model = local_model_for("ioc") if local else GEMINI_IOC_MODEL
    if local:
        prompt += _schema_hint(ExtractedIOCs)
    response = _generate_with_retry(
        _get_client(),
        model=model,
        contents=prompt,
        config=types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level="low"),
            response_mime_type="application/json",
            response_schema=ExtractedIOCs,
        ),
    )
    return ExtractedIOCs.model_validate_json(response.text)


def triage_alert(
    alert: dict,
    iocs: ExtractedIOCs,
    enrichment: EnrichmentBundle | None = None,
    alert_id: str = "",
    thinking_level: str = "high",
    model: str = GEMINI_TRIAGE_MODEL,
) -> TriageReport:
    """Stage 2: deep kill-chain triage.

    thinking_level controls reasoning depth — "low" / "medium" / "high" / "xhigh".
    model defaults to "gemini-4-neon"; pass "gemini-4-hydrogen" for cheaper smoke tests.
    With LLM_PROVIDER=local the configured local model is used instead (or
    pass model="local:<name>"); thinking_level is then controlled by
    LOCAL_LLM_THINK rather than per call.
    """
    local = llm_provider() == "local"
    if local:
        model = local_model_for("triage", model)
    sanitized = sanitize_log(alert)

    enrichment_section = ""
    if enrichment and (enrichment.virustotal or enrichment.abuseipdb):
        enrichment_section = (
            "\n\nThreat Intelligence Enrichment "
            "(incorporate into severity and summary — do not fabricate new values):\n"
            + enrichment.model_dump_json(indent=2)
        )

    prompt = (
        f"{_TRIAGE_SYSTEM}\n\n"
        f"Alert:\n{json.dumps(sanitized, indent=2, default=str)}\n\n"
        f"Extracted IOCs:\n{iocs.model_dump_json(indent=2)}"
        f"{enrichment_section}"
    )
    if local:
        prompt += _schema_hint(TriageDraft)

    response = _generate_with_retry(
        _get_client(),
        model=model,
        contents=prompt,
        config=types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=thinking_level),
            response_mime_type="application/json",
            response_schema=TriageDraft,
        ),
    )
    draft = TriageDraft.model_validate_json(response.text)
    report = TriageReport(
        **draft.model_dump(exclude={"sigma"}),
        sigma_rule=render_sigma(draft.sigma, draft.mitre_techniques),
        sigma_spec=draft.sigma,
    )

    # Patch caller-controlled metadata — do not let the LLM own these fields.
    report.alert_id = alert_id
    report.iocs = iocs
    report.enrichment = enrichment
    return report
