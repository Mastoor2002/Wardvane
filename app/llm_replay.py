"""
Replay backend (LLM_PROVIDER=replay) — no API key, no network, no cost.

Serves model responses that were recorded from real Gemini runs
(eval/fixtures/recorded/*.json) so the whole pipeline — sanitizer, IOC stage,
enrichment, triage, Sigma rendering, verifier gate, persistence and the web
workbench — can be demonstrated and tested without spending anything.

Only the two model calls are replayed.  Everything after them (Sigma
rendering, the verifier gate, the decision workflow) is the real code.

A fixture is matched by the sanitized alert JSON that appears in the prompt,
so only recorded alerts can be triaged; any other alert raises ReplayMiss.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.sanitizer import sanitize_log
from app.schemas import ExtractedIOCs, TriageDraft

_DEFAULT_DIR = Path(__file__).resolve().parent.parent / "eval" / "fixtures" / "recorded"


class ReplayMiss(RuntimeError):
    """The alert has no recorded model output."""


@dataclass(frozen=True)
class Recording:
    name: str
    raw_log: dict
    iocs: dict
    draft: dict
    prompt_key: str  # sanitized alert JSON exactly as the pipeline puts it in the prompt


def fixtures_dir() -> Path:
    return Path(os.environ.get("WARDVANE_REPLAY_DIR") or _DEFAULT_DIR)


def _prompt_key(raw_log: dict) -> str:
    # Must match how app.triage_agent serialises the alert into its prompts.
    return json.dumps(sanitize_log(raw_log), indent=2, default=str)


@lru_cache(maxsize=4)
def _load(directory: str) -> tuple[Recording, ...]:
    recs = []
    for path in sorted(Path(directory).glob("*.json")):
        data = json.loads(path.read_text())
        recs.append(Recording(
            name=path.stem,
            raw_log=data["raw_log"],
            iocs=data["iocs"],
            draft=data["draft"],
            prompt_key=_prompt_key(data["raw_log"]),
        ))
    return tuple(recs)


def recordings() -> tuple[Recording, ...]:
    return _load(str(fixtures_dir()))


def recording_for(raw_log: dict) -> Recording | None:
    key = _prompt_key(raw_log)
    return next((r for r in recordings() if r.prompt_key == key), None)


class _Response:
    def __init__(self, text: str):
        self.text = text
        self.usage_metadata = None


class _Models:
    def generate_content(self, *, model: str, contents: str, config: Any = None, **_: Any) -> _Response:
        schema = getattr(config, "response_schema", None)
        rec = next((r for r in recordings() if r.prompt_key in contents), None)
        if rec is None:
            names = ", ".join(r.name for r in recordings()) or "none"
            raise ReplayMiss(
                "Replay mode only has recorded model output for these alerts: "
                f"{names}. Set LLM_PROVIDER=gemini or local to triage other alerts."
            )
        if schema is ExtractedIOCs:
            return _Response(json.dumps(rec.iocs))
        if schema is TriageDraft:
            return _Response(json.dumps(rec.draft))
        raise ReplayMiss(f"Replay mode has no recording for response schema {schema!r}")


class ReplayClient:
    """Drop-in for genai.Client: exposes .models.generate_content()."""

    def __init__(self) -> None:
        self.models = _Models()
