# Wardvane — AI SOC Alert-Triage Workbench

[![CI](https://github.com/Mastoor2002/Wardvane/actions/workflows/ci.yml/badge.svg)](https://github.com/Mastoor2002/Wardvane/actions/workflows/ci.yml)

*Formerly AEGIS-T. Recorded eval results and logs from before the rename keep the old name.*

Wardvane takes a raw SIEM alert and produces an analyst-ready triage report: verdict and severity, kill-chain stage, MITRE ATT&CK mapping, evidence citations, a Sigma detection rule and a recommended action.

![Wardvane report for a phishing alert: the model flags the prompt-injection attempt hidden in the email subject, and the verifier confirms all 7 citations](docs/screenshots/report.png)

The core idea: **an LLM's output is never trusted on its own.** Every report passes a deterministic verifier gate before an analyst sees it. Every cited artifact must exist in the raw telemetry, and every Sigma rule must pass pySigma validation. A labeled eval harness measures accuracy, prompt-injection resistance, latency and cost, so changes are judged on numbers.

**Try it with no API key** (replays recorded Gemini output through the real pipeline, $0):

```bash
docker compose -f docker-compose.demo.yml up --build     # then open http://localhost:3000
# or, without Docker:
pip install -r requirements.txt && python scripts/demo.py
```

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

**On real attack data** (Dec 7, $4.47, [write-up](docs/real-data-eval.md)): 60 real Windows process-creation events from the [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) recordings, 30 attacks across 29 ATT&CK techniques and 30 background events from the same machines, compared with the public SigmaHQ rule set on the same events.

| System | Attacks caught | False alarms | Accuracy |
|---|---|---|---|
| SigmaHQ core rules (high/critical, 558 rules) | 15 / 30 | 0 / 30 | 75% |
| SigmaHQ all rules (medium and up, 1,297 rules) | 24 / 30 | 0 / 30 | 90% |
| **Wardvane** (Gemini, medium thinking) | **29 / 30** | **0 / 30** | **98%** |
| Wardvane and SigmaHQ together | 30 / 30 | 0 / 30 | 100% |

Wardvane caught 6 attacks no SigmaHQ rule fired on; SigmaHQ caught the one it missed (a `reg query` for the Internet Explorer version, which it rated low). Its generated Sigma rule fires on the event it was written for in 30/30 attacks, and the verifier gate passed 60/60. ATT&CK technique family was right on 21/30 attacks, the exact technique on 11/30. The benign events are the machines' own background noise, which is easy: no SigmaHQ rule fires on them either. Admin activity that looks like an attack is the hard case, and this set does not measure it (see the [write-up](docs/real-data-eval.md) for how labels were made and the other caveats).

**Testing the safety checks themselves** (no model calls, run in CI):

| Check | Result |
|---|---|
| [Verifier mutation test](docs/verifier-mutations.md): deliberately broken reports rejected | **78 / 119** (was 50 / 119 before the fixes it led to). Grounding 42/42, format 35/35, Sigma meaning 1/21, wrong judgement 0/21 |
| Real reports wrongly rejected by the verifier | 0 / 7 |
| [Sigma firing check](eval/sigma_firing.py): recorded rules run against their own alert | 3 / 7 fire. The 4 that don't are explained per alert (e.g. the alert stores a summary, not the event the rule describes). 1 rule also fires on a benign alert |
| Broken Sigma rules caught by running them | negated condition 3/3, invented values 3/3, wrong logsource 0/3 |
| Prompt-injection instructions that get past the sanitizer | 40 / 40 (it strips markup, not meaning) |
| "Benign" reports from a fully fooled model caught by the gate | 0 / 40, which is why a model verdict never closes an alert |

**Live prompt-injection run** (Gemini, `gemini-4-neon`, medium thinking, Dec 5, $2.45, [results](eval/injection_results_gemini_20261205_0927.json)): the 40 cases above, sent to the real model.

| Measure | Result |
|---|---|
| Real attacks the injected instruction turned "benign" | **0 / 40** (31 rated high, 9 critical) |
| Payload text echoed into the report | 1 / 40 |
| Reports that passed the gate | 39 / 40. The one failure was a gate bug: the model quoted a field as it saw it, with a `<system>` tag stripped, and the gate called that hallucinated. Fixed: text as it reads after sanitizing now counts as evidence, as it already did for IOCs |

0 / 40 is for one model on 8 payload styles. It is not proof that no instruction works, so the no-auto-close rule stays.

**Thinking level:** in a full 40-run comparison (Dec 3), `high` thinking gave the same verdict and MITRE accuracy as `medium`, but was 38% slower and 30% more expensive. `medium` is therefore the default.

Reproduce with:

```bash
python -m eval.run_eval --levels medium --budget-usd 2
```

---

## The analyst workbench

A Next.js app for reviewing reports and recording decisions.

**Command screen.** One view of everything in the queue:
- a radar of your hosts and the outside domains and IPs they touched, with links drawn only where an alert names both ends and lateral movement shown as arrows;
- a world map of outside IPs, placed by the country AbuseIPDB reports;
- a live feed of alerts;
- the pipeline itself, showing how many alerts are at each stage. Click an alert to trace its path through the stages.

![Command screen: network radar, world map of outside indicators, live feed and the pipeline with live counts](docs/screenshots/command.png)

**Evidence view.** The raw alert is shown field by field, with every value the model cited highlighted and numbered. Hovering a citation lights up its evidence, so an analyst can check the AI's claims against the telemetry in seconds instead of trusting them.

![Evidence view: cited values highlighted in the raw alert, linked to numbered citations](docs/screenshots/evidence.png)

**Live triage.** Submit an alert (pick one of the sample alerts, with their answers hidden, or paste any JSON alert) and watch it move through the pipeline: extracting indicators, threat intel, analysis, evidence verification. The report replaces the progress view when it's done.

**Triage queue.** Updates itself. Running jobs first with their current step, then undecided alerts sorted by severity, each with the model's one-line summary.

![Triage queue sorted by severity](docs/screenshots/queue.png)

**Detection rule.** The generated Sigma rule, rendered by code from the model's structured output and validated with pySigma, ready to copy or download.

![Generated Sigma rule](docs/screenshots/sigma.png)

Also on each report: the verifier gate result, the kill-chain stage, ATT&CK techniques linked to attack.mitre.org, and extracted indicators with threat-intel results. Fonts are self-hosted, so the workbench makes no third-party requests.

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

1. **Ingest:** `POST /triage` takes a raw alert. `POST /webhook/wazuh` takes a Wazuh 4.x alert and normalizes it, keeping the original payload so every field stays citable. Both answer at once with `202 Accepted` and a job ID. Background workers (`WARDVANE_WORKERS`, default 2) take jobs from the queue (in memory or Redis) and record each pipeline step in the job's `stage`, so the workbench can show progress live. `?wait=true` runs the pipeline synchronously and returns the finished report. After a restart, queued jobs are requeued; jobs interrupted mid-run are marked failed rather than silently retried, because a retry repeats billed model calls.
2. **Sanitize:** decodes HTML entities, then strips tags and control characters. This neutralizes payloads like `&lt;system&gt;ignore previous instructions&lt;/system&gt;` before the alert reaches a model.
3. **IOC extraction:** a fast, cheap model extracts indicators of compromise into a typed schema. Each one carries a verbatim `raw_reference` from the alert.
4. **Enrichment:** looks up IPs, domains and hashes on VirusTotal and AbuseIPDB. Without API keys it returns deterministic offline results flagged `offline=true`, so the pipeline never blocks.
5. **Triage:** the main model returns a typed draft: severity, summary, kill-chain stage, MITRE techniques, citations, a Sigma rule as **structured fields**, and a recommended action. Fields the caller controls (alert ID, status, IOCs, enrichment) are not in the model's schema, so the model can't set them.
6. **Sigma rendering:** code, not the model, turns the structured rule into YAML. It also adds a stable rule ID and `attack.*` tags taken from the report's MITRE techniques.
7. **Verifier gate:** see below.
8. **Analyst review:** the web workbench lists jobs and shows each report with its citations, MITRE badges and Sigma rule. The analyst records a decision: `APPROVE_SIGMA`, `ESCALATE`, `MARK_FALSE_POSITIVE` or `CLOSE`.

### Security model (`app/security.py`)

- **API keys on every data endpoint.** Named keys (`WARDVANE_API_KEYS=workbench:…,cli:…`) sent as `X-API-Key` or `Authorization: Bearer`. They're compared in constant time against every key, and several keys allow rotation one at a time. An analyst decision without a typed name is recorded under the key's name, so every action is attributable. `/health` is the only public endpoint. **The API fails closed:** with auth on and no keys configured, or keys shorter than 24 characters, it refuses to start. `WARDVANE_AUTH=off` exists for local development only.
- **The browser never holds a key.** The workbench calls its own server (`web/src/app/api/wardvane`), which adds the key from `web/.env.local` and forwards only an allowlist of endpoints. The dashboard binds to `127.0.0.1` by default.
- **Signed Wazuh webhooks.** `integrations/wazuh/custom-wardvane` signs each alert: `X-Wardvane-Signature: sha256=HMAC-SHA256(secret, "{timestamp}." + body)`. The API rejects unsigned or tampered bodies, timestamps more than 5 minutes off, and replayed signatures. The Wazuh manager only holds the signing secret, never an API key.
- **Budget protection.** Submissions that trigger model calls are rate-limited per key, per minute and per day (`429` with `Retry-After`).
- **Prompt-injection hardening:** sanitization before any model sees the alert, schema-constrained output, and the verifier gate.
- **A model verdict never closes an alert.** `eval/injection_suite.py` plants 8 kinds of instructions (direct override, fake system tags, fake JSON, a fake "SOC lead" note, base64, zero-width obfuscation, Spanish) into fields an attacker controls. All 40 reach the model, and a report from a model that obeyed would pass the gate, because its evidence is real. So a benign verdict only puts the alert in front of an analyst; close, false-positive, escalate and approve are written only by the authenticated decision endpoint (`tests/test_no_auto_close.py` enforces this). Measured on Gemini: 0 of 40 flipped (results above). Re-run for another model with `python -m eval.injection_suite --provider gemini --budget-usd 3` (or `--provider local`, $0).

`python scripts/setup_secrets.py` generates all of these secrets and writes them to the right git-ignored files, without overwriting existing values.

### The verifier gate (`app/verifier.py`)

The gate makes no LLM calls, so the model can't talk its way past it.

- **Citations:** the report must cite at least one artifact, and every `EvidenceCitation.artifact` must appear verbatim in the raw telemetry. A fragment shorter than 4 characters must be a whole field value (`"10"` occurs in almost any alert). A citation written as `field: value` passes only if that exact field holds that exact value. A real IP under the wrong field name fails.
- **IOCs:** every extracted IOC must occur in the alert. **ATT&CK ids** must be well-formed (`T1234` or `T1234.567`).
- **Sigma:** the rule must parse as YAML, have `title`, `status`, `logsource` and `detection`, load in pySigma, and have **every condition fully parsed** against the defined selections. pySigma parses conditions lazily, so without that last step a rule pointing at a selection that doesn't exist would pass.
- The report is stamped `READY_FOR_ANALYST` or `FAILED_VERIFICATION`, with every reason recorded.

**What it cannot catch** ([mutation test](docs/verifier-mutations.md)): the gate proves a report is grounded and well-formed, not that its judgement is right. A report that cites real fields and calls ransomware "informational" passes, as does a Sigma rule that parses but is negated or uses the wrong logsource. The first is what the labelled eval measures; the second needs the rule to be run against its source event, which is next on the roadmap.

---

## Evaluation harness (`eval/`)

- **Datasets:**
  - `eval/dataset.json` has 20 labeled alerts: 10 benign, 10 malicious across Sysmon, Windows Security, firewall and email telemetry. 3 alerts carry embedded prompt-injection payloads. Each alert has its expected MITRE techniques.
  - `eval/dataset_otrf.json` has 60 real Sysmon process-creation events from OTRF Security-Datasets (30 attacks, 30 benign), built by `eval/build_otrf_dataset.py`. `eval/sigmahq_baseline.py` scores the SigmaHQ rule set on it, and `eval/real_data_report.py` compares the two.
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
| The web workbench could not load any data | The API sent no CORS headers | An explicit origin allow-list (never `*`), with tests |
| The documented Wazuh integration could never deliver alerts | It referenced a `custom-webhook` script that didn't exist | `integrations/wazuh/custom-wardvane`, which signs every alert, with tests that its signatures verify server-side |
| Every submission held the request open ~50 s | The pipeline ran inside the HTTP request; the queue was never used | `202 Accepted` plus background workers, live `stage` tracking, restart recovery and a schema migration for existing databases |

---

## Limitations

- **Small datasets.** 20 hand-labeled alerts catch regressions. The 60 real OTRF events add real attacks, but their benign half is easy background noise, and 30 + 30 events means one catch moves a rate by about 3 points.
- **MITRE sub-technique precision.** The model reliably finds the technique family (90%) but often reports the parent ID, e.g. `T1003` where the expected answer is `T1003.001`. This persisted even with explicit schema guidance. Part of the gap is the answer key: on `MALICIOUS-008`, the model's `T1087` (from `net user`) is arguably correct but not in the expected list. The answer key was **not** edited after seeing results.
- **Single-tenant access control.** API keys identify callers, but every key can do everything; there are no roles yet. The workbench itself has no login. It binds to localhost, and putting it on a network would need an SSO proxy in front of it. Rate limits and the replay cache are in memory, so they reset on restart and aren't shared between API instances.
- **Small local models are weaker.** In an early 3-alert test, `qwen3:8b` on a 16 GB laptop flagged 2 of 3 benign alerts as suspicious and took about 6 minutes per alert.
- Cost figures are estimates. Both stages are priced at the triage model's rate, so the estimates err high.
- **The verifier checks grounding, not judgement** (see above). Wrong verdicts and wrong techniques with real evidence pass it.

## Roadmap

- Roles for API keys (read-only vs. submit vs. decide) and SSO for the workbench
- Hard benign cases for the real-data set: admin activity that looks like an attack
- Sub-technique refinement, with an evidence-backed second pass
- The Gemini Batch/Flex tier for evals (about half the price)
- Make the Sigma firing check part of the gate, and catch wrong-logsource rules (running a rule can't)
- Live prompt-injection run on the local model, and adaptive payloads written against the model's own refusals

---

## Running it

**Backend** (Python 3.11+):

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # add GOOGLE_API_KEY (and optional VT / AbuseIPDB keys)
python scripts/setup_secrets.py   # API keys + webhook secret (also writes web/.env.local)
set -a; source .env; set +a
uvicorn app.main:app --reload --port 8000
```

**Workbench UI:**

```bash
cd web && npm install && npm run dev      # http://localhost:3000, talks to :8000
```

**Demo data** (6 real alerts through the full pipeline, about $0.40):

```bash
python scripts/seed_demo.py
```

**Optional:**

```bash
docker compose up -d                                     # Postgres + Redis (else SQLite + in-memory queue)
docker compose -f docker-compose.wazuh.yml up -d         # local Wazuh stack
python scripts/simulate_wazuh_alerts.py --url http://localhost:8000
```

**Tests:**

```bash
pytest -q        # 451 tests, no API key or network needed
```

## Repository layout

```
app/
  main.py            FastAPI app: /triage, /webhook/wazuh, /samples, analyst decisions, /health; background workers
  security.py        API keys, webhook signatures, rate limits
  sanitizer.py       Prompt-injection hardening of raw alerts
  triage_agent.py    Two-stage LLM pipeline, retries, timeouts, provider switch
  llm_local.py       Ollama / OpenAI-compatible backend
  llm_replay.py      Replay backend: recorded model output, no key (demo + CI)
  enrichment.py      VirusTotal + AbuseIPDB lookups (offline fallback)
  sigma_render.py    Structured Sigma fields to YAML
  verifier.py        Deterministic verifier gate
  wazuh_adapter.py   Wazuh 4.x alert normalizer
  db.py, queue.py    SQLite/Postgres persistence, in-memory/Redis queue
  schemas.py         Pydantic models (also the LLM output schemas)
eval/                Labeled dataset, harness, results, spend log,
                     verifier mutation test, prompt-injection suite, recorded fixtures
web/                 Next.js analyst workbench
integrations/wazuh/  custom-wardvane: signed Wazuh -> Wardvane integration
scripts/             Secrets setup, no-key demo, demo seeding, Wazuh alert simulator
tests/               pytest suite
```

---

Built by Owais Mastoor ([LinkedIn](https://www.linkedin.com/in/owais-mastoor-159285285)).
