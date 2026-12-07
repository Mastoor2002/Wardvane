"""
Wazuh → Wardvane alert normalizer.

Maps real Wazuh 4.x JSON webhook payloads to the flat ``raw_log`` dict
expected by the triage pipeline.  The original payload is preserved under
the ``wazuh_original`` key so every field remains available for citation
matching and IOC extraction.

Public API
----------
normalize_wazuh_alert(payload) -> (alert_id, raw_log)
"""
from __future__ import annotations

import hashlib
from typing import Any


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def normalize_wazuh_alert(payload: dict) -> tuple[str, dict]:
    """Return (alert_id, raw_log) from a Wazuh 4.x alert dict.

    alert_id is prefixed with ``WAZUH-`` and derived from ``payload["id"]``
    when present; otherwise a stable SHA-256 prefix of the serialised payload
    is used so re-deliveries remain idempotent.

    raw_log is a flat dict with promoted metadata keys at the top level
    (agent, rule, MITRE) plus the original ``data`` block and
    ``wazuh_original`` for full-fidelity citation checks.
    """
    alert_id = _derive_alert_id(payload)

    agent   = payload.get("agent")   or {}
    rule    = payload.get("rule")    or {}
    manager = payload.get("manager") or {}
    mitre   = rule.get("mitre")      or {}

    raw_log: dict[str, Any] = {
        # ---- provenance ----
        "source":          "wazuh",
        "timestamp":       payload.get("timestamp", ""),
        "wazuh_alert_id":  payload.get("id", ""),
        "location":        payload.get("location", ""),
        "full_log":        payload.get("full_log", ""),

        # ---- agent ----
        "agent_id":        agent.get("id", ""),
        "agent_name":      agent.get("name", ""),
        "agent_ip":        agent.get("ip", ""),

        # ---- manager ----
        "manager_name":    manager.get("name", ""),

        # ---- rule ----
        "rule_id":          rule.get("id", ""),
        "rule_level":       rule.get("level", 0),
        "rule_description": rule.get("description", ""),
        "rule_groups":      rule.get("groups") or [],

        # ---- MITRE ATT&CK ----
        "mitre_ids":             mitre.get("id")        or [],
        "mitre_tactics":         mitre.get("tactic")    or [],
        "mitre_technique_names": mitre.get("technique") or [],

        # ---- event data (nested, preserved for IOC extraction) ----
        "data":    payload.get("data")    or {},
        "decoder": payload.get("decoder") or {},

        # ---- full payload for verbatim citation matching ----
        "wazuh_original": payload,
    }

    return alert_id, raw_log


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _derive_alert_id(payload: dict) -> str:
    if payload.get("id"):
        return f"WAZUH-{payload['id']}"
    fingerprint = hashlib.sha256(str(sorted(payload.items())).encode()).hexdigest()[:16]
    return f"WAZUH-{fingerprint}"
