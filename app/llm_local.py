"""
Local / self-hosted LLM backend.

Lets the triage pipeline run on a model you host yourself, so alert data
never leaves your machine or network and no per-token fees apply.

Two wire formats are supported (LOCAL_LLM_API):
  * "ollama" (default) — Ollama's native /api/chat with a JSON-schema
    `format`, which constrains decoding to the schema.
  * "openai"           — any OpenAI-compatible server (vLLM, LM Studio,
    llama.cpp server, Ollama's /v1) using response_format=json_schema.

The client mimics the small slice of the google-genai interface the
pipeline uses (`client.models.generate_content(...)` returning an object
with `.text` and `.usage_metadata`), so retry, timeout, empty-response and
token accounting in app.triage_agent work unchanged for both providers.

Environment variables
---------------------
  LOCAL_LLM_BASE_URL    default http://localhost:11434
  LOCAL_LLM_API         ollama | openai                  (default ollama)
  LOCAL_LLM_MODEL       model for stage 2 triage         (default qwen3:8b)
  LOCAL_IOC_MODEL       model for stage 1 IOC extraction (default = LOCAL_LLM_MODEL)
  LOCAL_LLM_NUM_CTX     context window, Ollama only      (default 16384)
  LOCAL_LLM_MAX_TOKENS  max output tokens                (default 8192)
  LOCAL_LLM_THINK       unset = model default; true/false/low/medium/high (Ollama only)
  LOCAL_LLM_API_KEY     bearer token for secured OpenAI-compatible servers
  LOCAL_LLM_TIMEOUT_S   per-request timeout in seconds   (default 600)
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any

import httpx

DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen3:8b"


class LocalLLMUnavailable(RuntimeError):
    """The local model server could not be reached or rejected the request."""


class LocalLLMTruncated(RuntimeError):
    """The model hit its output-token or context limit before finishing."""


@dataclass
class _Usage:
    prompt_token_count: int = 0
    candidates_token_count: int = 0
    thoughts_token_count: int = 0


@dataclass
class LocalResponse:
    text: str | None
    usage_metadata: _Usage
    finish_reason: str | None = None
    # Present so app.triage_agent._empty_response_reason can inspect it.
    prompt_feedback: Any = None

    @property
    def candidates(self) -> list:
        return [type("Candidate", (), {"finish_reason": self.finish_reason})()]


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _schema_for(config: Any) -> dict | None:
    """Pull a JSON schema out of a google-genai GenerateContentConfig (or dict)."""
    schema = getattr(config, "response_schema", None)
    if schema is None and isinstance(config, dict):
        schema = config.get("response_schema")
    if schema is None:
        return None
    if hasattr(schema, "model_json_schema"):
        return schema.model_json_schema()
    if isinstance(schema, dict):
        return schema
    raise TypeError(f"Unsupported response_schema type: {type(schema)!r}")


def _think_value(raw: str) -> bool | str | None:
    raw = raw.strip().lower()
    if not raw:
        return None
    if raw in ("true", "1", "yes", "on"):
        return True
    if raw in ("false", "0", "no", "off"):
        return False
    return raw  # "low" / "medium" / "high" for models that accept levels


class _Models:
    def __init__(self, owner: "LocalLLMClient") -> None:
        self._owner = owner

    def generate_content(self, *, model: str, contents: str, config: Any = None) -> LocalResponse:
        return self._owner._generate(model=model, prompt=contents, schema=_schema_for(config))


class LocalLLMClient:
    """Minimal google-genai-shaped client backed by a local model server."""

    def __init__(
        self,
        base_url: str | None = None,
        api: str | None = None,
        timeout_s: float | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = (base_url or os.environ.get("LOCAL_LLM_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.api = (api or os.environ.get("LOCAL_LLM_API") or "ollama").lower()
        if self.api not in ("ollama", "openai"):
            raise ValueError(f"LOCAL_LLM_API must be 'ollama' or 'openai', got {self.api!r}")
        timeout = timeout_s if timeout_s is not None else _env_int("LOCAL_LLM_TIMEOUT_S", 600)
        self._http = http_client or httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0))
        self.models = _Models(self)

    # -- request builders ---------------------------------------------------

    def _ollama_payload(self, model: str, prompt: str, schema: dict | None) -> dict:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "temperature": 0,
                "seed": 42,
                # Ollama's default context is small enough to silently cut the
                # alert prompt; always set it explicitly.
                "num_ctx": _env_int("LOCAL_LLM_NUM_CTX", 16384),
                "num_predict": _env_int("LOCAL_LLM_MAX_TOKENS", 8192),
            },
        }
        if schema is not None:
            payload["format"] = schema
        think = _think_value(os.environ.get("LOCAL_LLM_THINK", ""))
        if think is not None:
            payload["think"] = think
        return payload

    def _openai_payload(self, model: str, prompt: str, schema: dict | None) -> dict:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
            "seed": 42,
            "max_tokens": _env_int("LOCAL_LLM_MAX_TOKENS", 8192),
        }
        if schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": schema.get("title", "response"), "schema": schema},
            }
        return payload

    # -- core call ----------------------------------------------------------

    def _generate(self, *, model: str, prompt: str, schema: dict | None) -> LocalResponse:
        if self.api == "ollama":
            url, payload = f"{self.base_url}/api/chat", self._ollama_payload(model, prompt, schema)
        else:
            url, payload = f"{self.base_url}/v1/chat/completions", self._openai_payload(model, prompt, schema)

        headers = {}
        api_key = os.environ.get("LOCAL_LLM_API_KEY")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        try:
            resp = self._http.post(url, json=payload, headers=headers)
        except httpx.ConnectError as exc:
            hint = "start it with `ollama serve`" if self.api == "ollama" else "start your model server"
            raise LocalLLMUnavailable(
                f"Cannot reach local LLM server at {self.base_url} ({hint})."
            ) from exc

        if resp.status_code >= 500:
            # Phrased so app.triage_agent's retry logic treats it as transient.
            raise LocalLLMUnavailable(
                f"{resp.status_code} UNAVAILABLE from local LLM server: {resp.text[:300]}"
                if resp.status_code == 503
                else f"Local LLM server error {resp.status_code}: {resp.text[:300]}"
            )
        if resp.status_code == 404:
            raise LocalLLMUnavailable(
                f"Model '{model}' not found on {self.base_url} — pull it first "
                f"(e.g. `ollama pull {model}`). Server said: {resp.text[:200]}"
            )
        if resp.status_code >= 400:
            raise LocalLLMUnavailable(f"Local LLM request rejected ({resp.status_code}): {resp.text[:300]}")

        data = resp.json()
        if self.api == "ollama":
            text = (data.get("message") or {}).get("content")
            finish = data.get("done_reason")
            usage = _Usage(data.get("prompt_eval_count") or 0, data.get("eval_count") or 0)
        else:
            choice = (data.get("choices") or [{}])[0]
            text = (choice.get("message") or {}).get("content")
            finish = choice.get("finish_reason")
            u = data.get("usage") or {}
            usage = _Usage(u.get("prompt_tokens") or 0, u.get("completion_tokens") or 0)

        if finish == "length":
            raise LocalLLMTruncated(
                f"Model '{model}' stopped at its token limit before finishing the JSON. "
                "Raise LOCAL_LLM_MAX_TOKENS / LOCAL_LLM_NUM_CTX or use a model that thinks less."
            )
        return LocalResponse(text=text or None, usage_metadata=usage, finish_reason=finish)


def local_model_for(stage: str, requested: str | None = None) -> str:
    """Resolve which local model to use for 'ioc' or 'triage'.

    An explicit 'local:<name>' request wins; cloud model names (gemini-*) are
    replaced by the configured local model.
    """
    if requested and requested.startswith("local:"):
        return requested[len("local:"):]
    if requested and not requested.startswith("gemini"):
        return requested
    triage = os.environ.get("LOCAL_LLM_MODEL") or DEFAULT_MODEL
    if stage == "ioc":
        return os.environ.get("LOCAL_IOC_MODEL") or triage
    return triage


def describe() -> str:
    """One-line description of the active local config (for logs / eval headers)."""
    return json.dumps({
        "api": os.environ.get("LOCAL_LLM_API") or "ollama",
        "base_url": os.environ.get("LOCAL_LLM_BASE_URL") or DEFAULT_BASE_URL,
        "triage_model": local_model_for("triage"),
        "ioc_model": local_model_for("ioc"),
    })
