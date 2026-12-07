from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.db import (
    count_jobs,
    create_job,
    get_job,
    init_db,
    list_jobs,
    list_unfinished_jobs,
    new_job_id,
    update_job,
)
from app.enrichment import enrich_iocs
from app.queue import get_queue, init_queue
from app.sanitizer import sanitize_log
from app.security import Principal, rate_limiter, require_api_key, validate_config, verify_webhook
from app.schemas import AnalystDecision, JobStatus
from app.triage_agent import extract_iocs, triage_alert
from app.verifier import gate
from app.wazuh_adapter import normalize_wazuh_alert


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

@asynccontextmanager
async def _lifespan(application: FastAPI):
    # Both init_db and init_queue are idempotent: if a test fixture has
    # already injected an engine / queue, these are no-ops.
    validate_config()          # refuse to start without API keys (unless WARDVANE_AUTH=off)
    init_db()
    init_queue()
    _recover_unfinished_jobs()
    workers = [asyncio.create_task(_worker(i)) for i in range(_worker_count())]
    try:
        yield
    finally:
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)


logger = logging.getLogger("wardvane.api")

# Live pipeline steps, stored in the job's `stage` column so the workbench
# can show progress while a job runs in the background.
PIPELINE_STAGES = ("queued", "extracting_iocs", "enriching", "triaging", "verifying", "done")

_TERMINAL = {
    JobStatus.READY_FOR_ANALYST.value,
    JobStatus.FAILED_VERIFICATION.value,
    JobStatus.FAILED.value,
}


def _worker_count() -> int:
    """Background triage workers (WARDVANE_WORKERS, default 2; 0 disables)."""
    try:
        return max(0, int(os.environ.get("WARDVANE_WORKERS", "2")))
    except ValueError:
        return 2


app = FastAPI(
    title="AI SOC Triage Engine",
    description="Ingests SIEM alerts, enriches IOCs, performs kill-chain analysis.",
    version="0.2.0",
    lifespan=_lifespan,
)


def _cors_origins() -> list[str]:
    """Browser origins allowed to call the API (the analyst workbench).

    Explicit allow-list, never "*": WARDVANE_CORS_ORIGINS is a comma-separated
    list, defaulting to the local Next.js dev server.
    """
    import os
    raw = os.environ.get("WARDVANE_CORS_ORIGINS") or "http://localhost:3000,http://127.0.0.1:3000"
    return [o.strip() for o in raw.split(",") if o.strip()]


app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------

class AlertRequest(BaseModel):
    alert_id: str
    raw_log: dict


class DecisionRequest(BaseModel):
    decision: AnalystDecision
    analyst_id: str = ""
    note: str = ""


def _thinking_level() -> str:
    """Stage-2 thinking level for API traffic.

    Defaults to "medium": in the Dec 2026 eval, "high" gave identical verdict
    and MITRE accuracy at ~38% more latency and ~30% more cost.
    """
    import os
    return (os.environ.get("WARDVANE_THINKING_LEVEL") or "medium").strip().lower()


# ---------------------------------------------------------------------------
# Shared pipeline runner (stages 2–7)
# ---------------------------------------------------------------------------

async def _run_triage_pipeline(
    job_id: str, alert_id: str, raw_log: dict, *, raise_http: bool = True
) -> dict | None:
    """Execute the full triage pipeline for an already-created job.

    Pipeline stages
      2. Sanitize + mark PROCESSING
      3. Extract IOCs          gemini-4-hydrogen  thinking_level=low
      4. Enrich IOCs           VirusTotal + AbuseIPDB (offline mock when keys absent)
      5. Kill-chain triage     gemini-4-neon  thinking_level=$WARDVANE_THINKING_LEVEL (default medium)
      6. Deterministic gate    citation check + pySigma validation
      7. Persist final status  READY_FOR_ANALYST | FAILED_VERIFICATION

    Each step is recorded in the job's `stage` column as it starts.
    Any unhandled exception marks the job FAILED; with raise_http it is
    re-raised as HTTP 500 (synchronous requests), otherwise logged
    (background workers).
    """
    loop = asyncio.get_event_loop()
    t0 = time.monotonic()

    try:
        # Stage 2 — sanitize + transition to PROCESSING
        sanitized = sanitize_log(raw_log)
        await loop.run_in_executor(
            None,
            partial(update_job, job_id,
                    status=JobStatus.PROCESSING,
                    stage="extracting_iocs",
                    sanitized_log=sanitized),
        )

        # Stage 3 — IOC extraction
        iocs = await loop.run_in_executor(
            None, partial(extract_iocs, raw_log)
        )
        iocs.alert_id = alert_id
        await loop.run_in_executor(
            None, partial(update_job, job_id, iocs=iocs.model_dump(mode="json"), stage="enriching")
        )

        # Stage 4 — threat-intel enrichment
        enrichment = await loop.run_in_executor(
            None, partial(enrich_iocs, iocs)
        )
        await loop.run_in_executor(
            None, partial(update_job, job_id, enrichment=enrichment.model_dump(mode="json"),
                          stage="triaging")
        )

        # Stage 5 — deep triage
        report = await loop.run_in_executor(
            None,
            partial(triage_alert, raw_log, iocs, enrichment, alert_id,
                    thinking_level=_thinking_level()),
        )

        # Stage 6 — deterministic verification gate
        await loop.run_in_executor(None, partial(update_job, job_id, stage="verifying"))
        verified = gate(report, raw_log)

        # Stage 7 — persist final outcome
        elapsed_ms = (time.monotonic() - t0) * 1000
        await loop.run_in_executor(
            None,
            partial(update_job, job_id,
                    status=verified.status.value,
                    stage="done",
                    triage_report=verified.model_dump(mode="json"),
                    verification_errors=verified.verification_errors,
                    latency_ms=elapsed_ms),
        )
        return {"job_id": job_id, **verified.model_dump(mode="json")}

    except Exception as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000
        await loop.run_in_executor(
            None,
            partial(update_job, job_id,
                    status=JobStatus.FAILED,
                    error_message=str(exc),
                    latency_ms=elapsed_ms),
        )
        if raise_http:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        logger.warning("triage job %s failed: %s", job_id, exc)
        return None


# ---------------------------------------------------------------------------
# Background processing
# ---------------------------------------------------------------------------

async def _worker(n: int) -> None:
    """Pull job ids off the queue and run the pipeline for each."""
    loop = asyncio.get_event_loop()
    while True:
        try:
            job_id = await loop.run_in_executor(None, get_queue().pop)
            if job_id is None:
                await asyncio.sleep(0.5)
                continue
            job = await loop.run_in_executor(None, partial(get_job, job_id))
            if job is None or job["status"] != JobStatus.QUEUED.value:
                continue  # already handled (e.g. a synchronous ?wait=true run)
            await _run_triage_pipeline(job_id, job["alert_id"], job["raw_log"], raise_http=False)
        except asyncio.CancelledError:
            raise
        except Exception:  # never let one bad job kill the worker
            logger.exception("worker %d crashed on a job; continuing", n)
            await asyncio.sleep(1)


def _recover_unfinished_jobs() -> None:
    """After a restart: requeue jobs that never started, fail interrupted ones.

    Interrupted jobs are not retried automatically, because a retry repeats
    billed model calls; the analyst can resubmit them.
    """
    for job in list_unfinished_jobs():
        if job["status"] == JobStatus.QUEUED.value:
            get_queue().push(job["job_id"])
        else:
            update_job(job["job_id"], status=JobStatus.FAILED, stage="failed",
                       error_message="Interrupted by an API restart. Resubmit the alert to retry.")


async def _accept(alert_id: str, raw_log: dict, wait: bool):
    """Create a job, then either queue it (202) or run it now (wait=true)."""
    loop = asyncio.get_event_loop()
    job_id = new_job_id()
    await loop.run_in_executor(None, partial(create_job, job_id, alert_id, raw_log))
    if wait or _worker_count() == 0:
        return await _run_triage_pipeline(job_id, alert_id, raw_log)
    get_queue().push(job_id)
    return JSONResponse(
        status_code=202,
        content={"job_id": job_id, "alert_id": alert_id, "status": JobStatus.QUEUED.value,
                 "stage": "queued"},
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/triage", response_model=None)
async def triage(
    request: AlertRequest,
    wait: bool = Query(default=False, description="Run synchronously and return the finished report"),
    principal: Principal = Depends(require_api_key),
):
    """Submit an alert. Returns 202 with a job id at once; poll GET /triage/{job_id}.

    With ?wait=true the request blocks until the report is finished (scripts, tests).
    Rate-limited per API key because every submission makes billed model calls.
    """
    rate_limiter.check(principal.name)
    return await _accept(request.alert_id, request.raw_log, wait)


@app.get("/triage", response_model=None)
async def list_triage_jobs(
    status: str | None = Query(default=None, description="Filter by pipeline status"),
    analyst_decision: str | None = Query(default=None, description="Filter by analyst decision"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_api_key),
):
    """Paginated list of triage jobs with optional status/verdict filters."""
    loop = asyncio.get_event_loop()
    jobs = await loop.run_in_executor(
        None,
        partial(list_jobs,
                status=status,
                analyst_decision=analyst_decision,
                limit=limit,
                offset=offset),
    )
    total = await loop.run_in_executor(
        None,
        partial(count_jobs, status=status, analyst_decision=analyst_decision),
    )
    return {"jobs": jobs, "total": total, "limit": limit, "offset": offset}


@app.get("/triage/{job_id}", response_model=None)
async def get_triage_job(job_id: str, principal: Principal = Depends(require_api_key)):
    """Retrieve a stored triage job by its UUID."""
    loop = asyncio.get_event_loop()
    job = await loop.run_in_executor(None, partial(get_job, job_id))
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
    return job


@app.post("/triage/{job_id}/decision", response_model=None)
async def analyst_decision_endpoint(
    job_id: str,
    request: DecisionRequest,
    principal: Principal = Depends(require_api_key),
):
    """Record an analyst decision (APPROVE_SIGMA / ESCALATE / MARK_FALSE_POSITIVE / CLOSE)."""
    loop = asyncio.get_event_loop()
    job = await loop.run_in_executor(None, partial(get_job, job_id))
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
    await loop.run_in_executor(
        None,
        partial(update_job, job_id,
                analyst_decision=request.decision.value,
                analyst_decision_at=time.time(),
                # Typed name if given, otherwise the API key's name: every
                # decision is attributable.
                analyst_id=request.analyst_id.strip() or principal.name,
                analyst_note=request.note),
    )
    updated = await loop.run_in_executor(None, partial(get_job, job_id))
    return updated


@app.post("/webhook/wazuh", response_model=None)
async def wazuh_webhook(
    request: Request,
    wait: bool = Query(default=False, description="Run synchronously and return the finished report"),
):
    """Normalize a Wazuh 4.x alert and queue it for triage (202), or run it now with ?wait=true.

    Authenticated by HMAC signature (see app.security) rather than an API key,
    so the Wazuh manager never holds an API key.
    """
    body = await request.body()
    verify_webhook(request, body)
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(status_code=422, detail="Body is not valid JSON")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Body must be a JSON object")
    rate_limiter.check("wazuh-webhook")
    alert_id, raw_log = normalize_wazuh_alert(payload)
    return await _accept(alert_id, raw_log, wait)


_SAMPLE_FIELDS = ("process_name", "command_line", "email_subject", "url", "user_agent",
                  "event_description", "dst_ip", "query", "attachment_name", "event_type")


@app.get("/samples", response_model=None)
async def samples(principal: Principal = Depends(require_api_key)):
    """Sample alerts for the workbench's submit screen.

    Labels, expected answers and descriptive ids are withheld so the samples
    don't give away the verdict.
    """
    path = Path(__file__).resolve().parent.parent / "eval" / "dataset.json"
    try:
        dataset = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"samples": []}
    from app.triage_agent import llm_provider
    replay = llm_provider() == "replay"
    if replay:
        from app.llm_replay import recording_for
    out = []
    for i, case in enumerate(dataset, start=1):
        raw = case.get("raw_log", {})
        if replay and recording_for(raw) is None:
            continue  # replay mode can only triage alerts with recorded model output
        preview = [{"field": f, "value": str(raw[f])[:140]} for f in _SAMPLE_FIELDS if f in raw][:2]
        out.append({
            "sample_id": f"SAMPLE-{i:02d}",
            "source": raw.get("source", "unknown"),
            "host": raw.get("computer") or raw.get("src_ip") or "",
            "preview": preview,
            "raw_log": raw,
        })
    return {"samples": out}


@app.get("/health")
async def health():
    loop = asyncio.get_event_loop()
    depth = await loop.run_in_executor(None, get_queue().length)
    from app.security import auth_enabled
    # Unauthenticated on purpose (load balancers, uptime checks); reveals no data.
    return {"status": "ok", "workers": _worker_count(), "queue_depth": depth,
            "auth": "on" if auth_enabled() else "off"}
