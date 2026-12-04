from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from functools import partial

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from app.db import (
    count_jobs,
    create_job,
    get_job,
    init_db,
    list_jobs,
    new_job_id,
    update_job,
)
from app.enrichment import enrich_iocs
from app.queue import get_queue, init_queue
from app.sanitizer import sanitize_log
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
    init_db()
    init_queue()
    yield


app = FastAPI(
    title="AI SOC Triage Engine",
    description="Ingests SIEM alerts, enriches IOCs, performs kill-chain analysis.",
    version="0.2.0",
    lifespan=_lifespan,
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


# ---------------------------------------------------------------------------
# Shared pipeline runner (stages 2–7)
# ---------------------------------------------------------------------------

async def _run_triage_pipeline(
    job_id: str, alert_id: str, raw_log: dict
) -> dict:
    """Execute the full triage pipeline for an already-created job.

    Pipeline stages
      2. Sanitize + mark PROCESSING
      3. Extract IOCs          gemini-4-hydrogen  thinking_level=low
      4. Enrich IOCs           VirusTotal + AbuseIPDB (offline mock when keys absent)
      5. Kill-chain triage     gemini-4-neon  thinking_level=high
      6. Deterministic gate    citation check + pySigma validation
      7. Persist final status  READY_FOR_ANALYST | FAILED_VERIFICATION

    Any unhandled exception marks the job FAILED and re-raises as HTTP 500.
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
                    sanitized_log=sanitized),
        )

        # Stage 3 — IOC extraction
        iocs = await loop.run_in_executor(
            None, partial(extract_iocs, raw_log)
        )
        iocs.alert_id = alert_id
        await loop.run_in_executor(
            None, partial(update_job, job_id, iocs=iocs.model_dump(mode="json"))
        )

        # Stage 4 — threat-intel enrichment
        enrichment = await loop.run_in_executor(
            None, partial(enrich_iocs, iocs)
        )
        await loop.run_in_executor(
            None, partial(update_job, job_id, enrichment=enrichment.model_dump(mode="json"))
        )

        # Stage 5 — deep triage
        report = await loop.run_in_executor(
            None,
            partial(triage_alert, raw_log, iocs, enrichment, alert_id),
        )

        # Stage 6 — deterministic verification gate
        verified = gate(report, raw_log)

        # Stage 7 — persist final outcome
        elapsed_ms = (time.monotonic() - t0) * 1000
        await loop.run_in_executor(
            None,
            partial(update_job, job_id,
                    status=verified.status.value,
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
        raise HTTPException(status_code=500, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/triage", response_model=None)
async def triage(request: AlertRequest):
    """Submit an alert for async triage (stages 1–7)."""
    loop = asyncio.get_event_loop()
    job_id = new_job_id()
    # Stage 1 — record job as QUEUED
    await loop.run_in_executor(
        None, partial(create_job, job_id, request.alert_id, request.raw_log)
    )
    get_queue().push(job_id)
    return await _run_triage_pipeline(job_id, request.alert_id, request.raw_log)


@app.get("/triage", response_model=None)
async def list_triage_jobs(
    status: str | None = Query(default=None, description="Filter by pipeline status"),
    analyst_decision: str | None = Query(default=None, description="Filter by analyst decision"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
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
async def get_triage_job(job_id: str):
    """Retrieve a stored triage job by its UUID."""
    loop = asyncio.get_event_loop()
    job = await loop.run_in_executor(None, partial(get_job, job_id))
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
    return job


@app.post("/triage/{job_id}/decision", response_model=None)
async def analyst_decision_endpoint(job_id: str, request: DecisionRequest):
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
                analyst_id=request.analyst_id,
                analyst_note=request.note),
    )
    updated = await loop.run_in_executor(None, partial(get_job, job_id))
    return updated


@app.post("/webhook/wazuh", response_model=None)
async def wazuh_webhook(payload: dict):
    """Normalize a Wazuh 4.x alert and run it through the full triage pipeline."""
    loop = asyncio.get_event_loop()
    alert_id, raw_log = normalize_wazuh_alert(payload)
    job_id = new_job_id()
    # Stage 1 — record job as QUEUED
    await loop.run_in_executor(
        None, partial(create_job, job_id, alert_id, raw_log)
    )
    get_queue().push(job_id)
    return await _run_triage_pipeline(job_id, alert_id, raw_log)


@app.get("/health")
async def health():
    return {"status": "ok"}
