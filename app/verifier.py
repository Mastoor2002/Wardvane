"""
Deterministic triage verifier — no LLM calls.

Two checks run sequentially:
  1. Citation check  — every EvidenceCitation.artifact must appear verbatim
                       as a substring of at least one string value in the
                       raw telemetry dict.
  2. Sigma check     — the sigma_rule field must parse as valid YAML and
                       pass pySigma structural validation.

gate() is the single public entry point.  It stamps the report's status
field with READY_FOR_ANALYST or FAILED_VERIFICATION and records all
error messages in report.verification_errors.
"""
from __future__ import annotations

import json
import re
from typing import Any

import yaml
from sigma.exceptions import SigmaError
from sigma.rule import SigmaRule

from app.schemas import TriageReport, TriageStatus

_REQUIRED_SIGMA_FIELDS = ("title", "status", "logsource", "detection")


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _strip_code_fence(text: str) -> str:
    """Remove markdown code fences that models sometimes wrap YAML in.

    Handles both  ```yaml ... ```  and  ``` ... ```  variants.
    """
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        # Drop the opening fence line (e.g. ```yaml or ```)
        start = 1
        # Drop the closing fence line if present
        end = len(lines) - 1 if lines[-1].strip() == "```" else len(lines)
        return "\n".join(lines[start:end])
    return text


def _collect_strings(obj: Any) -> list[str]:
    """Recursively collect every string value from a nested dict/list."""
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
    # Numeric / boolean primitives — convert so numeric IOCs can be matched.
    return [str(obj)]


def normalize_sigma_rule(text: str) -> tuple[str, bool]:
    """Return (rule_text, repaired) — a format-only repair, never a content one.

    Models occasionally emit a valid Sigma rule in the wrong YAML *layout*:
      * flattened onto one line in flow style without the outer braces
        ("title: X, status: experimental, logsource: {...}, detection: {...}")
      * with escaped newlines ("title: X\\nstatus: ...") inside a JSON string

    When the text does not parse as-is but one of these layouts parses to a
    mapping, the rule is re-emitted as standard block YAML.  The keys and
    values are untouched, so the gate's structural checks still decide
    whether the rule is acceptable.  Anything else is returned unchanged.
    """
    original = _strip_code_fence(text)
    try:
        yaml.safe_load(original)
        return original, False
    except yaml.YAMLError:
        pass

    candidates: list[str] = []
    stripped = original.strip()
    if "\\n" in stripped and "\n" not in stripped:
        candidates.append(stripped.replace("\\n", "\n"))
    if stripped and not stripped.startswith(("{", "[")):
        candidates.append("{" + " ".join(stripped.splitlines()) + "}")

    for candidate in candidates:
        try:
            parsed = yaml.safe_load(candidate)
        except yaml.YAMLError:
            continue
        if isinstance(parsed, dict):
            return yaml.safe_dump(parsed, sort_keys=False, default_flow_style=False), True

    return original, False


# ---------------------------------------------------------------------------
# Public verification functions
# ---------------------------------------------------------------------------

# "field: value", "field=value" or '"field": "value"' — models (especially
# smaller local ones) often cite evidence in this form.
_KEY_VALUE_RE = re.compile(r'^\s*"?([A-Za-z0-9_.\-]+)"?\s*[:=]\s*(.+?)\s*,?\s*$')


def _collect_fields(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    """Flatten telemetry into (dotted_path, leaf_value) pairs."""
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_collect_fields(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_collect_fields(item, prefix))
    else:
        out.append((prefix, obj))
    return out


def _key_value_citation_found(artifact: str, fields: list[tuple[str, Any]]) -> bool:
    """True when artifact is 'key: value' and that exact field holds that value.

    Stricter than the plain substring check: the field name must match (as
    the full dotted path or its last segment) AND the value must match that
    field — a real value under the wrong field name still fails.
    """
    m = _KEY_VALUE_RE.match(artifact)
    if not m:
        return False
    key, value = m.group(1), m.group(2).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if not value:
        return False
    for path, leaf in fields:
        if path != key and path.split(".")[-1] != key:
            continue
        if isinstance(leaf, str):
            # Telemetry strings may contain escaped backslashes as cited.
            if value in leaf or value.replace("\\\\", "\\") in leaf:
                return True
        elif value in (str(leaf), json.dumps(leaf)):
            return True
    return False


def verify_citations(
    report: TriageReport, raw_telemetry: dict
) -> tuple[bool, list[str]]:
    """Return (passed, error_list).

    Passes when every EvidenceCitation.artifact is a substring of at least
    one string value drawn from raw_telemetry, or is written as
    "field: value" where that exact field holds that exact value.
    """
    telemetry_strings = _collect_strings(raw_telemetry)
    telemetry_fields = _collect_fields(raw_telemetry)
    errors: list[str] = []

    for citation in report.citations:
        artifact = citation.artifact.strip()
        found = any(artifact in s for s in telemetry_strings) or _key_value_citation_found(
            artifact, telemetry_fields
        )
        if not found:
            errors.append(
                f"Hallucinated citation: '{artifact}' not found verbatim in telemetry"
            )

    return len(errors) == 0, errors


def verify_sigma_rule(sigma_yaml: str) -> tuple[bool, list[str]]:
    """Return (passed, error_list).

    Validates the Sigma YAML in two stages:
      a) Parse as YAML and check required top-level keys.
      b) Pass through SigmaRule.from_yaml() for structural validation and
         fully parse every condition against the defined selections.
    """
    errors: list[str] = []

    sigma_yaml = _strip_code_fence(sigma_yaml)

    try:
        parsed = yaml.safe_load(sigma_yaml)
    except yaml.YAMLError as exc:
        errors.append(f"YAML parse error: {exc}")
        return False, errors

    if not isinstance(parsed, dict):
        errors.append("Sigma rule must be a YAML mapping, got non-dict")
        return False, errors

    for field in _REQUIRED_SIGMA_FIELDS:
        if field not in parsed:
            errors.append(f"Sigma rule missing required field: '{field}'")

    if errors:
        return False, errors

    try:
        rule = SigmaRule.from_yaml(sigma_yaml)
        # pySigma parses conditions lazily; force it so a condition that
        # references an undefined selection (or is malformed) fails here.
        for condition in rule.detection.parsed_condition:
            _ = condition.parsed
    except SigmaError as exc:
        errors.append(f"pySigma validation error: {exc}")
    except Exception as exc:  # pragma: no cover — unexpected pySigma internals
        errors.append(f"Unexpected Sigma error: {exc}")

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Gate
# ---------------------------------------------------------------------------

def gate(report: TriageReport, raw_telemetry: dict) -> TriageReport:
    """Run all verification checks and stamp report.status.

    Modifies *report* in place and returns it.  Call this before surfacing
    any TriageReport to analysts.
    """
    # Format-only repair (see normalize_sigma_rule) so analysts and the UI
    # see standard block YAML.  Content is still fully validated below.
    report.sigma_rule, _ = normalize_sigma_rule(report.sigma_rule)

    citation_ok, citation_errors = verify_citations(report, raw_telemetry)
    sigma_ok, sigma_errors = verify_sigma_rule(report.sigma_rule)

    all_errors = citation_errors + sigma_errors
    report.verification_errors = all_errors

    if citation_ok and sigma_ok:
        report.status = TriageStatus.READY_FOR_ANALYST
    else:
        report.status = TriageStatus.FAILED_VERIFICATION

    return report
