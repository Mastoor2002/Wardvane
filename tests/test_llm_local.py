"""Tests for the local / self-hosted LLM backend (no real server needed)."""
from __future__ import annotations

import json

import httpx
import pytest

from app.llm_local import (
    LocalLLMClient,
    LocalLLMTruncated,
    LocalLLMUnavailable,
    local_model_for,
)
from app.schemas import ExtractedIOCs, TriageDraft, TriageReport


class _Cfg:
    """Stand-in for google-genai GenerateContentConfig."""

    def __init__(self, schema):
        self.response_schema = schema


def _client(handler, api="ollama"):
    transport = httpx.MockTransport(handler)
    return LocalLLMClient(
        base_url="http://llm.test", api=api, http_client=httpx.Client(transport=transport)
    )


_DRAFT = {
    "severity": "high",
    "summary": "s",
    "kill_chain_stage": "Exploitation",
    "mitre_techniques": [
        {"technique_id": "T1059.001", "technique_name": "PowerShell",
         "tactic": "Execution", "confidence": 0.9}
    ],
    "citations": [{"artifact": "powershell.exe", "field_path": "p", "relevance": "r"}],
    "sigma": {
        "title": "Suspicious PowerShell", "description": "d", "status": "experimental",
        "level": "high", "logsource": {"category": "process_creation", "product": "windows"},
        "selections": [{"name": "selection", "matches": [
            {"field": "Image", "modifier": "endswith", "values": ["\\powershell.exe"]}]}],
        "condition": "selection", "falsepositives": [],
    },
    "recommended_action": "isolate",
}


# ---------------------------------------------------------------------------
# Ollama wire format
# ---------------------------------------------------------------------------

class TestOllamaApi:
    def test_request_shape_and_response(self, monkeypatch):
        monkeypatch.delenv("LOCAL_LLM_THINK", raising=False)
        seen = {}

        def handler(request: httpx.Request):
            seen["url"] = str(request.url)
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={
                "message": {"content": json.dumps(_DRAFT)},
                "done_reason": "stop", "prompt_eval_count": 1200, "eval_count": 800,
            })

        resp = _client(handler).models.generate_content(
            model="qwen3:8b", contents="hello", config=_Cfg(TriageDraft))
        body = seen["body"]
        assert seen["url"] == "http://llm.test/api/chat"
        assert body["model"] == "qwen3:8b" and body["stream"] is False
        assert body["format"]["title"] == "TriageDraft"
        assert body["options"]["num_ctx"] >= 8192      # never Ollama's tiny default
        assert body["options"]["temperature"] == 0
        assert "think" not in body
        assert resp.usage_metadata.prompt_token_count == 1200
        assert resp.usage_metadata.candidates_token_count == 800
        draft = TriageDraft.model_validate_json(resp.text)
        assert draft.severity == "high" and draft.sigma.condition == "selection"

    def test_think_env_forwarded(self, monkeypatch):
        monkeypatch.setenv("LOCAL_LLM_THINK", "false")
        bodies = []

        def handler(request):
            bodies.append(json.loads(request.content))
            return httpx.Response(200, json={"message": {"content": "{}"}, "done_reason": "stop"})

        _client(handler).models.generate_content(model="m", contents="x", config=_Cfg(ExtractedIOCs))
        assert bodies[0]["think"] is False

    def test_length_cutoff_raises_truncated(self):
        def handler(request):
            return httpx.Response(200, json={"message": {"content": '{"sev'}, "done_reason": "length"})

        with pytest.raises(LocalLLMTruncated):
            _client(handler).models.generate_content(model="m", contents="x", config=_Cfg(TriageDraft))

    def test_empty_content_returns_none_text(self):
        def handler(request):
            return httpx.Response(200, json={"message": {"content": ""}, "done_reason": "stop"})

        resp = _client(handler).models.generate_content(model="m", contents="x", config=None)
        assert resp.text is None

    def test_missing_model_gives_pull_hint(self):
        def handler(request):
            return httpx.Response(404, json={"error": "model 'qwen3:8b' not found"})

        with pytest.raises(LocalLLMUnavailable, match="ollama pull qwen3:8b"):
            _client(handler).models.generate_content(model="qwen3:8b", contents="x", config=None)

    def test_server_down_gives_clear_error(self):
        def handler(request):
            raise httpx.ConnectError("refused", request=request)

        with pytest.raises(LocalLLMUnavailable, match="ollama serve"):
            _client(handler).models.generate_content(model="m", contents="x", config=None)

    def test_503_is_retryable_by_pipeline(self):
        from app.triage_agent import _is_transient_503

        def handler(request):
            return httpx.Response(503, text="busy")

        with pytest.raises(LocalLLMUnavailable) as ei:
            _client(handler).models.generate_content(model="m", contents="x", config=None)
        assert _is_transient_503(ei.value)


# ---------------------------------------------------------------------------
# OpenAI-compatible wire format (vLLM / LM Studio / llama.cpp server)
# ---------------------------------------------------------------------------

class TestOpenAICompatibleApi:
    def test_request_shape_and_response(self, monkeypatch):
        monkeypatch.setenv("LOCAL_LLM_API_KEY", "secret-token")
        seen = {}

        def handler(request):
            seen["url"] = str(request.url)
            seen["auth"] = request.headers.get("authorization")
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={
                "choices": [{"message": {"content": json.dumps(_DRAFT)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20},
            })

        resp = _client(handler, api="openai").models.generate_content(
            model="Qwen/Qwen3-8B", contents="x", config=_Cfg(TriageDraft))
        assert seen["url"] == "http://llm.test/v1/chat/completions"
        assert seen["auth"] == "Bearer secret-token"
        rf = seen["body"]["response_format"]
        assert rf["type"] == "json_schema" and rf["json_schema"]["schema"]["title"] == "TriageDraft"
        assert resp.usage_metadata.candidates_token_count == 20

    def test_invalid_api_name_rejected(self):
        with pytest.raises(ValueError):
            LocalLLMClient(api="grpc")


# ---------------------------------------------------------------------------
# Model resolution and pipeline wiring
# ---------------------------------------------------------------------------

class TestModelResolution:
    def test_defaults(self, monkeypatch):
        monkeypatch.delenv("LOCAL_LLM_MODEL", raising=False)
        monkeypatch.delenv("LOCAL_IOC_MODEL", raising=False)
        assert local_model_for("triage") == "qwen3:8b"
        assert local_model_for("ioc") == "qwen3:8b"

    def test_cloud_name_replaced_explicit_kept(self, monkeypatch):
        monkeypatch.setenv("LOCAL_LLM_MODEL", "gemma4:12b")
        monkeypatch.setenv("LOCAL_IOC_MODEL", "gemma4:e4b")
        assert local_model_for("triage", "gemini-4-neon") == "gemma4:12b"
        assert local_model_for("triage", "local:phi4:14b") == "phi4:14b"
        assert local_model_for("ioc") == "gemma4:e4b"


class TestPipelineOnLocalProvider:
    def test_full_pipeline_uses_local_server(self, monkeypatch):
        """extract_iocs + triage_alert + gate run end-to-end against a fake Ollama."""
        from app import triage_agent
        from app.verifier import gate

        monkeypatch.setenv("LLM_PROVIDER", "local")
        monkeypatch.setenv("LOCAL_LLM_MODEL", "qwen3:8b")
        calls = []

        def handler(request):
            body = json.loads(request.content)
            calls.append(body)
            if body["format"]["title"] == "ExtractedIOCs":
                content = {"iocs": [{"value": "powershell.exe", "ioc_type": "process",
                                     "confidence": 0.9, "raw_reference": "powershell.exe"}]}
            else:
                content = _DRAFT
            return httpx.Response(200, json={"message": {"content": json.dumps(content)},
                                             "done_reason": "stop",
                                             "prompt_eval_count": 5, "eval_count": 7})

        triage_agent.reset_clients()
        monkeypatch.setattr(triage_agent, "_local_client", _client(handler))
        try:
            alert = {"process": {"name": "powershell.exe"}}
            iocs = triage_agent.extract_iocs(alert)
            report = triage_agent.triage_alert(alert, iocs, None, "A-1")
            verified = gate(report, alert)
        finally:
            triage_agent.reset_clients()

        assert [c["model"] for c in calls] == ["qwen3:8b", "qwen3:8b"]
        assert "JSON schema" in calls[1]["messages"][0]["content"]
        assert verified.alert_id == "A-1"
        assert verified.status.value == "READY_FOR_ANALYST", verified.verification_errors

    def test_bad_provider_rejected(self, monkeypatch):
        from app.triage_agent import llm_provider
        monkeypatch.setenv("LLM_PROVIDER", "openai")
        with pytest.raises(ValueError):
            llm_provider()


class TestEvalLocalCost:
    def test_local_runs_cost_nothing(self):
        from eval.run_eval import aggregate_results
        r = {"thinking_level": "medium", "verdict_correct": True, "mitre_recall": 1.0,
             "gate_passed": True, "latency_ms": 1.0, "input_tokens": 10**6,
             "output_tokens": 10**6, "is_injection": False, "error": None}
        agg = aggregate_results([r], "medium", triage_model="local:qwen3:8b")
        assert agg["estimated_cost_usd"] == 0


class TestLocalTimeouts:
    def test_timeout_not_retried_on_local(self, monkeypatch):
        from app.triage_agent import _is_transient_503
        monkeypatch.setenv("LLM_PROVIDER", "local")
        assert not _is_transient_503(httpx.ReadTimeout("timed out"))

    def test_timeout_still_retried_on_gemini(self, monkeypatch):
        from app.triage_agent import _is_transient_503
        monkeypatch.setenv("LLM_PROVIDER", "gemini")
        assert _is_transient_503(httpx.ReadTimeout("timed out"))
