"""
Deterministic Sigma YAML rendering.

The triage model fills a structured SigmaRuleSpec; this module serialises it
to standard Sigma YAML.  Formatting is therefore never the model's job, and
the verifier (pySigma) still validates the rendered rule's structure.
"""
from __future__ import annotations

import re
import uuid
from typing import Any, Iterable

import yaml

from app.schemas import MITRETechnique, SigmaRuleSpec

# Fixed namespace so the same rule title always yields the same rule id.
_RULE_ID_NAMESPACE = uuid.UUID("6f1c3c3e-5a0b-4d1e-9a52-ae615e7a0001")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)


def _identifier(name: str) -> str:
    ident = re.sub(r"\W+", "_", name.strip()).strip("_").lower()
    if not ident:
        ident = "selection"
    if ident[0].isdigit():
        ident = f"sel_{ident}"
    return ident


def _value(v: str) -> Any:
    v = v.strip() if isinstance(v, str) else v
    # EventIDs, ports etc. are integers in Sigma rules.
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,18}", v):
        return int(v)
    return v


def _tags(techniques: Iterable[MITRETechnique] | None) -> list[str]:
    tags: list[str] = []
    for t in techniques or []:
        tid = (t.technique_id or "").strip()
        if _TECHNIQUE_RE.match(tid):
            tag = f"attack.{tid.lower()}"
            if tag not in tags:
                tags.append(tag)
    return tags


def render_sigma(spec: SigmaRuleSpec, techniques: Iterable[MITRETechnique] | None = None) -> str:
    """Render a SigmaRuleSpec (plus ATT&CK tags) as block-style Sigma YAML."""
    detection: dict[str, Any] = {}
    renames: dict[str, str] = {}
    for sel in spec.selections:
        ident = _identifier(sel.name)
        base, n = ident, 2
        while ident in detection:  # keep duplicate names distinct
            ident, n = f"{base}_{n}", n + 1
        renames[sel.name.strip()] = ident
        block: dict[str, Any] = {}
        for m in sel.matches:
            key = m.field.strip() + (f"|{m.modifier}" if m.modifier else "")
            values = [_value(v) for v in m.values if str(v).strip() != ""]
            if not values:
                continue
            existing = block.get(key)
            if existing is not None:  # same key twice -> OR the values
                existing = existing if isinstance(existing, list) else [existing]
                values = existing + [v for v in values if v not in existing]
            block[key] = values[0] if len(values) == 1 else values
        detection[ident] = block

    condition = spec.condition.strip()
    # Map the names the model used in the condition onto the sanitised ones.
    for original in sorted(renames, key=len, reverse=True):
        if original != renames[original]:
            condition = re.sub(rf"(?<![\w*]){re.escape(original)}(?![\w*])", renames[original], condition)
    detection["condition"] = condition

    logsource = {k: v for k, v in spec.logsource.model_dump().items() if v}

    rule: dict[str, Any] = {
        "title": spec.title.strip(),
        "id": str(uuid.uuid5(_RULE_ID_NAMESPACE, spec.title.strip().lower())),
        "status": spec.status,
        "description": spec.description.strip(),
    }
    tags = _tags(techniques)
    if tags:
        rule["tags"] = tags
    rule["logsource"] = logsource
    rule["detection"] = detection
    if spec.falsepositives:
        rule["falsepositives"] = [fp for fp in spec.falsepositives if fp.strip()]
    rule["level"] = spec.level

    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True,
                          default_flow_style=False, width=1000)
