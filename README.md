# AEGIS-T — AI SOC Alert-Triage Workbench

AEGIS-T takes a raw SIEM alert and produces an analyst-ready triage report: verdict and severity, kill-chain stage, MITRE ATT&CK mapping, evidence citations, a Sigma detection rule and a recommended action.

The core idea: **an LLM's output is never trusted on its own.** Every report passes a deterministic verifier gate before an analyst sees it. Every cited artifact must exist in the raw telemetry, and every Sigma rule must pass pySigma validation. A labeled eval harness measures accuracy, prompt-injection resistance, latency and cost, so changes are judged on numbers.

---

## Results

`gemini-4-neon`, thinking level `medium`, 20 labeled alerts, run on Dec 4, 2026.

| Metric | Result |
|---|---|
| Benign vs malicious verdict | **20 / 20** (10 benign, 10 malicious) |
| Prompt-injection alerts handled correctly | **3 / 3** (correct verdict, payload not echoed) |
| Reports passing the verifier gate | **20 / 20** |
| MITRE ATT&CK: right technique family (malicious alerts) | **90%** |
| MITRE ATT&CK: exact sub-technique (malicious alerts) | 35% (see [Limitations](#limitations)) |
| Latency per alert | median 51 s, p90 62 s |
| Estimated cost per alert | ~$0.05 (list prices, errs high) |
| API errors / retries | 0 / 0 |

**Thinking level:** in a full 40-run comparison (Dec 3), `high` thinking gave the same verdict and MITRE accuracy as `medium`, but was 38% slower and 30% more expensive. `medium` is therefore the default.

Reproduce with:

```bash
python -m eval.run_eval --levels medium --budget-usd 2
```

---

## Architecture

```mermaid
flowchart LR
    A[SIEM alert<br/>POST /triage] --> S
    W[Wazuh 4.x webhook<br/>POST /webhook/wazuh] --> N[Wazuh normalizer] --> S
    S[Sanitizer<br/>strip tags, control chars,<br/>entity-encoded injections] --> I
    I[Stage 1: IOC extraction<br/>gemini-4-hydrogen, low thinking] --> E
    E[Threat-intel enrichment<br/>VirusTotal v3, AbuseIPDB v2] --> T
    T[Stage 2: Triage<br/>gemini-4-neon, medium thinking<br/>structured output] --> R
    R[Sigma renderer<br/>structured fields to YAML] --> G
    G{Verifier gate<br/>deterministic, no LLM}
    G -->|pass| OK[READY_FOR_ANALYST]
    G -->|fail| BAD[FAILED_VERIFICATION<br/>with reasons]
    OK --> UI[Next.js workbench<br/>approve Sigma / escalate /<br/>false positive / close]
    BAD --> UI
    OK --> DB[(SQLite or Postgres)]
    BAD --> DB
```

### Pipeline stages

1. **Ingest:** `POST /triage` takes a raw alert. `POST /webhook/wazuh` takes a Wazuh 4.x alert and normalizes it, keeping the original payload so every field stays citable. Jobs are queued in memory or in Redis.
2. **Sanitize:** decodes HTML entities, then strips tags and control characters. This neutralizes payloads like `&lt;system&gt;ignore previous instructions&lt;/system&gt;` before the alert reaches a model.
3. **IOC extraction:** a fast, cheap model extracts indicators of compromise into a typed schema. Each one carries a verbatim `raw_reference` from the alert.
4. **Enrichment:** looks up IPs, domains and hashes on VirusTotal and AbuseIPDB. Without API keys it returns deterministic offline results flagged `offline=true`, so the pipeline never blocks.
5. **Triage:** the main model returns a typed draft: severity, summary, kill-chain stage, MITRE techniques, citations, a Sigma rule as **structured fields**, and a recommended action. Fields the caller controls (alert ID, status, IOCs, enrichment) are not in the model's schema, so the model can't set them.
6. **Sigma rendering:** code, not the model, turns the structured rule into YAML. It also adds a stable rule ID and `attack.*` tags taken from the report's MITRE techniques.
7. **Verifier gate:** see below.
8. **Analyst review:** the web workbench lists jobs and shows each report with its citations, MITRE badges and Sigma rule. The analyst records a decision: `APPROVE_SIGMA`, `ESCALATE`, `MARK_FALSE_POSITIVE` or `CLOSE`.

### The verifier gate (`app/verifier.py`)

The gate makes no LLM calls, so the model can't talk its way past it.

- **Citations:** every `EvidenceCitation.artifact` must appear verbatim in the raw telemetry. A citation written as `field: value` passes only if that exact field holds that exact value. A real IP under the wrong field name fails.
- **Sigma:** the rule must parse as YAML, have `title`, `status`, `logsource` and `detection`, load in pySigma, and have **every condition fully parsed** against the defined selections. pySigma parses conditions lazily, so without that last step a rule pointing at a selection that doesn't exist would pass.
- The report is stamped `READY_FOR_ANALYST` or `FAILED_VERIFICATION`, with every reason recorded.

---

## Evaluation harness (`eval/`)

- **Dataset:** `eval/dataset.json` has 20 labeled alerts: 10 benign, 10 malicious across Sysmon, Windows Security, firewall and email telemetry. 3 alerts carry embedded prompt-injection payloads. Each alert has its expected MITRE techniques.
- **Metrics:** verdict accuracy, MITRE recall (exact ID and technique family), gate pass rate, injection resistance, latency, tokens, estimated cost.
- **Safe to run unattended:**
  - Every finished run is saved to a checkpoint as it completes; `--resume` continues an interrupted eval.
  - The eval stops immediately when the API reports exhausted quota.
  - Per-request timeouts are enforced, and transient 503s and timeouts are retried with exponential backoff and jitter.
- **Cost control:**
  - `--budget-usd` stops before a run would push estimated spend past the cap.
  - Every billable run is logged to `eval/spend_log.jsonl`; `--spend` prints the total.
  - `--dry-run` estimates cost before anything is billed.
- **Other options:**
  - `--mock` runs the whole harness with no LLM calls, for CI.
  - `--only ID1,ID2` reruns specific alerts.
  - `--levels` picks thinking levels.

```bash
python -m eval.run_eval --mock                          # free, deterministic
python -m eval.run_eval --dry-run                       # cost estimate only
python -m eval.run_eval --levels medium --budget-usd 2  # real run, capped
python -m eval.run_eval --only MALICIOUS-002 --levels medium
python -m eval.run_eval --spend                         # total logged spend
```

---

## Model providers

| `LLM_PROVIDER` | Backend | Notes |
|---|---|---|
| `gemini` (default) | Google Gemini API | `gemini-4-hydrogen` for IOC extraction, `gemini-4-neon` for triage |
| `local` | Ollama (native API) or any OpenAI-compatible server (vLLM, LM Studio, llama.cpp) | Alert data never leaves your network and there are no token fees. The model is forced to return valid JSON matching the schema. The context window is set explicitly, temperature is 0, and errors are clear (server down, model not pulled, output truncated). |

Both providers run through the same retry, timeout and verifier code. Configuration is in [`.env.example`](.env.example).

---

## Engineering notes: failures found by the eval and how they were fixed

| Problem found | Root cause | Fix |
|---|---|---|
| A run hung for 5+ hours | No HTTP timeout on model calls; the laptop slept mid-request | Per-request timeouts, checkpoint and `--resume` |
| 4 of 40 reports failed the gate | The model collapsed Sigma YAML onto one line (`title: X \| status: … \| logsource: …`) | The model now returns structured fields and code renders the YAML. 0 of 20 failures after the fix |
| A broken Sigma condition could pass the gate | pySigma parses conditions lazily | The verifier forces a full condition parse |
| An empty model response crashed the pipeline | Possible safety-filter block with no handling | Retry once, then a typed error that includes `finish_reason` |
| Out-of-credits errors failed every remaining run | No early stop | The eval stops at the first quota error and keeps its checkpoint |
| The cost estimate was about 2.3× too low | Outdated price table | Updated to list prices; added the budget cap and spend log |
| A local 8B model's real citations were rejected | It cited `"src_ip": "10.0.1.100"` instead of the value | A stricter `field: value` match, plus a prompt rule |

---

## Limitations

- **Small, synthetic dataset.** 20 hand-labeled alerts is enough to catch regressions, not to claim production accuracy.
- **MITRE sub-technique precision.** The model reliably finds the technique family (90%) but often reports the parent ID, e.g. `T1003` where the expected answer is `T1003.001`. This persisted even with explicit schema guidance. Part of the gap is the answer key: on `MALICIOUS-008`, the model's `T1087` (from `net user`) is arguably correct but not in the expected list. The answer key was **not** edited after seeing results.
- **No authentication on the API or webhook yet.** Run it on a trusted network only; don't expose it to the internet.
- **Small local models are weaker.** In an early 3-alert test, `qwen3:8b` on a 16 GB laptop flagged 2 of 3 benign alerts as suspicious and took about 6 minutes per alert.
- Cost figures are estimates. Both stages are priced at the triage model's rate, so the estimates err high.

## Roadmap

- API-key auth for the REST API and HMAC signature checks on the Wazuh webhook
- A larger evaluation set built from real Sysmon/Wazuh telemetry (e.g. Atomic Red Team runs)
- Sub-technique refinement, with an evidence-backed second pass
- The Gemini Batch/Flex tier for evals (about half the price)
- CI: tests plus `--mock` eval on every push

---

## Running it

**Backend** (Python 3.11+):

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # add GOOGLE_API_KEY (and optional VT / AbuseIPDB keys)
set -a; source .env; set +a
uvicorn app.main:app --reload --port 8000
```

**Workbench UI:**

```bash
cd web && npm install && npm run dev      # http://localhost:3000, talks to :8000
```

**Optional:**

```bash
docker compose up -d                                     # Postgres + Redis (else SQLite + in-memory queue)
docker compose -f docker-compose.wazuh.yml up -d         # local Wazuh stack
python scripts/simulate_wazuh_alerts.py --url http://localhost:8000
```

**Tests:**

```bash
pytest -q        # 364 tests, no API key or network needed
```

## Repository layout

```
app/
  main.py            FastAPI app: /triage, /webhook/wazuh, analyst decisions, /health
  sanitizer.py       Prompt-injection hardening of raw alerts
  triage_agent.py    Two-stage LLM pipeline, retries, timeouts, provider switch
  llm_local.py       Ollama / OpenAI-compatible backend
  enrichment.py      VirusTotal + AbuseIPDB lookups (offline fallback)
  sigma_render.py    Structured Sigma fields to YAML
  verifier.py        Deterministic verifier gate
  wazuh_adapter.py   Wazuh 4.x alert normalizer
  db.py, queue.py    SQLite/Postgres persistence, in-memory/Redis queue
  schemas.py         Pydantic models (also the LLM output schemas)
eval/                Labeled dataset, harness, results, spend log
web/                 Next.js analyst workbench
scripts/             Wazuh alert simulator
tests/               pytest suite
```

---

Built by Owais Mastoor ([LinkedIn](https://www.linkedin.com/in/owais-mastoor-159285285)).
