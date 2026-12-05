"""
Persistence layer — synchronous SQLAlchemy, SQLite (default) or PostgreSQL.

Backend selection:
  DATABASE_URL set  → PostgreSQL (or any SQLAlchemy-compatible URL)
  DATABASE_URL unset → SQLite file  aegis_soc.db  in the working directory

All public functions are synchronous; call them from async contexts via
asyncio.get_event_loop().run_in_executor().

Thread-safety: SQLAlchemy engine + connection pool are thread-safe.

Test isolation: call init_db("sqlite:///:memory:") to get an isolated
in-memory database, then reset_db() in teardown.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from enum import Enum
from typing import Any

from sqlalchemy import Column, Float, MetaData, String, Table, Text, create_engine, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.pool import StaticPool

from app.schemas import JobStatus

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_metadata = MetaData()

_jobs = Table(
    "triage_jobs",
    _metadata,
    Column("job_id",             String(36),  primary_key=True),
    Column("alert_id",           String(255), nullable=False),
    Column("status",             String(50),  nullable=False),
    Column("stage",              String(50)),   # live pipeline step, see PIPELINE_STAGES
    Column("created_at",         Float,       nullable=False),   # Unix timestamp
    Column("updated_at",         Float,       nullable=False),
    Column("raw_log",            Text),
    Column("sanitized_log",      Text),
    Column("iocs",               Text),
    Column("enrichment",         Text),
    Column("triage_report",      Text),
    Column("verification_errors",Text),
    Column("latency_ms",         Float),
    Column("error_message",      Text),
    Column("analyst_decision",   String(50)),   # AnalystDecision enum value, nullable
    Column("analyst_decision_at",Float),         # Unix timestamp, nullable
    Column("analyst_id",         String(255)),   # who made the decision, nullable
    Column("analyst_note",       Text),           # free-text note, nullable
)

# Fields whose TEXT values should be JSON-decoded on read.
_JSON_FIELDS = frozenset({
    "raw_log", "sanitized_log", "iocs",
    "enrichment", "triage_report", "verification_errors",
})

# ---------------------------------------------------------------------------
# Engine management
# ---------------------------------------------------------------------------

_engine: Engine | None = None


def _make_engine(url: str) -> Engine:
    if "sqlite:///:memory:" in url:
        return create_engine(
            url,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    if url.startswith("sqlite"):
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url)


def init_db(database_url: str | None = None) -> None:
    """Initialise the engine and create tables.

    If *database_url* is None and an engine already exists the call is a
    no-op (safe to call from FastAPI startup without overwriting a
    test-injected engine).  Pass an explicit URL to force re-initialisation.
    """
    global _engine
    if database_url is None and _engine is not None:
        return
    url = database_url or os.environ.get("DATABASE_URL", "") or "sqlite:///aegis_soc.db"
    _engine = _make_engine(url)
    _metadata.create_all(_engine)
    _migrate(_engine)


def _migrate(engine: Engine) -> None:
    """Add columns introduced after a database was first created.

    create_all() only creates missing tables, so databases from earlier
    versions get new nullable columns added here.
    """
    from sqlalchemy import inspect

    existing = {c["name"] for c in inspect(engine).get_columns("triage_jobs")}
    with engine.begin() as conn:
        if "stage" not in existing:
            conn.execute(text("ALTER TABLE triage_jobs ADD COLUMN stage VARCHAR(50)"))


def reset_db() -> None:
    """Dispose the current engine — used for test isolation."""
    global _engine
    if _engine is not None:
        _engine.dispose()
        _engine = None


def _get_engine() -> Engine:
    if _engine is None:
        init_db()
    return _engine


# ---------------------------------------------------------------------------
# Serialisation helpers
# ---------------------------------------------------------------------------

def _ser(v: Any) -> Any:
    """Serialise a Python value for TEXT storage."""
    if hasattr(v, "model_dump"):          # Pydantic model
        return json.dumps(v.model_dump(mode="json"))
    if isinstance(v, (dict, list)):
        return json.dumps(v, default=str)
    if isinstance(v, Enum):
        return v.value
    return v


def _deser(result: dict) -> dict:
    """JSON-decode TEXT columns back to Python objects in place."""
    for field in _JSON_FIELDS:
        raw = result.get(field)
        if raw and isinstance(raw, str):
            try:
                result[field] = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                pass
    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def new_job_id() -> str:
    return str(uuid.uuid4())


def create_job(job_id: str, alert_id: str, raw_log: dict) -> None:
    """Insert a new job row with status QUEUED."""
    now = time.time()
    with _get_engine().begin() as conn:
        conn.execute(
            _jobs.insert().values(
                job_id=job_id,
                alert_id=alert_id,
                status=JobStatus.QUEUED.value,
                stage="queued",
                created_at=now,
                updated_at=now,
                raw_log=json.dumps(raw_log, default=str),
            )
        )


def update_job(job_id: str, **fields: Any) -> None:
    """Update any subset of columns on an existing job row.

    Values are automatically serialised (Pydantic models → JSON string,
    dicts/lists → JSON string, Enums → .value).
    """
    updates: dict[str, Any] = {k: _ser(v) for k, v in fields.items()}
    updates["updated_at"] = time.time()
    with _get_engine().begin() as conn:
        conn.execute(
            _jobs.update()
            .where(_jobs.c.job_id == job_id)
            .values(**updates)
        )


def get_job(job_id: str) -> dict | None:
    """Return the full job record as a plain dict, or None if not found."""
    with _get_engine().connect() as conn:
        row = conn.execute(
            _jobs.select().where(_jobs.c.job_id == job_id)
        ).fetchone()
    if row is None:
        return None
    return _deser(dict(row._mapping))


def list_jobs(
    status: str | None = None,
    analyst_decision: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    """Return a paginated, newest-first list of job records."""
    q = (
        _jobs.select()
        .order_by(_jobs.c.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if status is not None:
        q = q.where(_jobs.c.status == status)
    if analyst_decision is not None:
        q = q.where(_jobs.c.analyst_decision == analyst_decision)
    with _get_engine().connect() as conn:
        rows = conn.execute(q).fetchall()
    return [_deser(dict(row._mapping)) for row in rows]


def count_jobs(
    status: str | None = None,
    analyst_decision: str | None = None,
) -> int:
    """Return the total job count matching the given filters."""
    q = select(func.count()).select_from(_jobs)
    if status is not None:
        q = q.where(_jobs.c.status == status)
    if analyst_decision is not None:
        q = q.where(_jobs.c.analyst_decision == analyst_decision)
    with _get_engine().connect() as conn:
        return conn.execute(q).scalar() or 0


def list_unfinished_jobs() -> list[dict]:
    """Jobs still QUEUED or PROCESSING — used to recover after a restart."""
    q = (
        select(_jobs.c.job_id, _jobs.c.status)
        .where(_jobs.c.status.in_([JobStatus.QUEUED.value, JobStatus.PROCESSING.value]))
        .order_by(_jobs.c.created_at)
    )
    with _get_engine().connect() as conn:
        return [dict(r._mapping) for r in conn.execute(q).fetchall()]
