"""
Deterministic log sanitizer — no LLM calls.

Strips XML/HTML tags, control characters, and null bytes from SIEM alert
dicts before they are serialized into model prompts.  Entity-encoded
injection attempts (e.g. &lt;system&gt;) are neutralized by decoding
entities first and then stripping the revealed tags.
"""
from __future__ import annotations

import html
import re
from typing import Any

# Matches any XML/HTML tag, including CDATA and processing instructions.
_TAG_RE = re.compile(r"<[^>]*>", re.DOTALL)

# C0 controls except HT (\x09), LF (\x0a), CR (\x0d); also DEL (\x7f).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_string(value: str) -> str:
    # 1. Decode HTML entities to surface encoded-tag injections.
    value = html.unescape(value)
    # 2. Strip XML/HTML tags (including any revealed by step 1).
    value = _TAG_RE.sub("", value)
    # 3. Remove dangerous control characters (null bytes, BEL, etc.).
    value = _CTRL_RE.sub("", value)
    return value


def _sanitize_value(obj: Any) -> Any:
    if isinstance(obj, str):
        return _sanitize_string(obj)
    if isinstance(obj, dict):
        return {k: _sanitize_value(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_value(item) for item in obj]
    return obj


def sanitize_log(log: dict) -> dict:
    """Return a sanitized copy of *log* safe to include in model prompts."""
    return _sanitize_value(log)
