import asyncio
import json
import os
import re
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd
import psycopg
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

ALERTS_FILE = (
    PROJECT_ROOT / "data" / "outputs" / "alert_explanations.parquet"
)
SUPERVISOR_FILE = (
    PROJECT_ROOT / "data" / "outputs" / "supervisor_agent_results.parquet"
)
SIM_EVENTS_TABLE_AVAILABLE = False  # set to True once simulation module creates the table

DB_CONFIG = {
    "host": os.environ["DB_HOST"],
    "port": int(os.environ["DB_PORT"]),
    "dbname": os.environ["DB_NAME"],
    "user": os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
    "connect_timeout": 5,
}

@asynccontextmanager
async def lifespan(application: FastAPI):
    pipeline_task = asyncio.create_task(_live_pipeline_worker())
    application.state.live_pipeline_task = pipeline_task
    try:
        yield
    finally:
        pipeline_task.cancel()
        try:
            await pipeline_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Insider Threat Detection API",
    description=(
        "API for historical multi-agent fusion, normalized security events, "
        "live Windows event processing, and PostgreSQL incident management."
    ),
    version="1.3.0",
    lifespan=lifespan,
)

# Mount chart data router
from src.api.charts import router as charts_router  # noqa: E402
from src.api.auth import router as auth_router  # noqa: E402
from src.api.auth import get_current_user, require_role  # noqa: E402

app.include_router(charts_router)
app.include_router(auth_router)

try:
    from src.api.simulation import router as sim_router
    app.include_router(sim_router)
except ImportError:
    pass  # simulation module not yet available

from src.api.admin_api import router as admin_router  # noqa: E402
from src.api.employee_api import router as employee_router  # noqa: E402
app.include_router(admin_router)
app.include_router(employee_router)


class SecurityEventIn(BaseModel):
    source_event_id: Optional[str] = None
    event_timestamp: datetime
    host_name: str = Field(min_length=1, max_length=255)
    user_name: Optional[str] = None
    event_source: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=100)
    event_code: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)


class AlertStatusUpdate(BaseModel):
    status: str = Field(pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")


def get_connection():
    try:
        return psycopg.connect(**DB_CONFIG, row_factory=dict_row)
    except psycopg.Error as exc:
        raise HTTPException(
            status_code=503,
            detail="PostgreSQL is unavailable.",
        ) from exc


LIVE_ALERT_SELECT = """
    SELECT
        a.alert_id,
        a.event_id,
        a.user_name,
        a.detected_at,
        COALESCE(ass.risk_score, a.risk_score) AS risk_score,
        COALESCE(ass.risk_level, a.risk_level) AS risk_level,
        COALESCE(ass.priority, a.priority) AS priority,
        COALESCE(ass.scoring_reason, a.explanation) AS explanation,
        COALESCE(ass.recommended_action, a.recommended_action) AS recommended_action,
        a.risk_score AS alert_risk_score,
        a.risk_level AS alert_risk_level,
        a.agent_evidence,
        a.status,
        e.host_name,
        e.event_code,
        e.event_timestamp,
        e.event_source,
        p.event_category,
        p.signal_status,
        ass.assessment_status,
        ass.scoring_breakdown,
        ass.extracted_evidence,
        ass.correlated_events,
        ass.scoring_mode,
        ass.assessed_at
    FROM security_alerts AS a
    LEFT JOIN security_events AS e
        ON e.event_id = a.event_id
    LEFT JOIN live_event_processing AS p
        ON p.event_id = a.event_id
    LEFT JOIN live_event_assessments AS ass
        ON ass.event_id = a.event_id
"""

LIVE_ASSESSMENT_SELECT = """
    SELECT
        ass.assessment_id,
        ass.event_id,
        ass.assessment_status,
        ass.risk_score,
        ass.risk_level,
        ass.priority,
        ass.scoring_reason,
        ass.recommended_action,
        ass.scoring_breakdown,
        ass.extracted_evidence,
        ass.correlated_events,
        ass.scoring_mode,
        ass.assessed_at,
        e.host_name,
        e.user_name,
        e.event_code,
        e.event_timestamp,
        e.event_source,
        p.event_category,
        p.signal_status,
        p.classification_reason
    FROM live_event_assessments AS ass
    JOIN security_events AS e
        ON e.event_id = ass.event_id
    LEFT JOIN live_event_processing AS p
        ON p.event_id = ass.event_id
"""


def _like_contains(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace("%", "\\%")
        .replace("_", "\\_")
    )
    return f"%{escaped}%"


def _raise_live_query_error(exc: psycopg.Error, detail: str):
    if isinstance(exc, psycopg.errors.UndefinedTable):
        raise HTTPException(
            status_code=503,
            detail="Live monitoring tables are not initialized.",
        ) from exc
    raise HTTPException(status_code=500, detail=detail) from exc


def _fetch_live_alert(conn, alert_id: int):
    return conn.execute(
        LIVE_ALERT_SELECT + " WHERE a.alert_id = %s",
        (alert_id,),
    ).fetchone()


def _read_parquet_with_fallback(path: Path) -> pd.DataFrame:
    """Read parquet data using any installed engine without hardcoding fastparquet."""
    engines = ["fastparquet", "pyarrow", None]
    last_error: Optional[Exception] = None

    for engine in engines:
        try:
            if engine is None:
                return pd.read_parquet(path)
            return pd.read_parquet(path, engine=engine)
        except (ImportError, ValueError, TypeError) as exc:
            last_error = exc

    if last_error is not None:
        raise last_error
    raise RuntimeError(f"Could not read parquet file: {path}")


@lru_cache(maxsize=1)
def _load_alerts_cached(modified_ns: int) -> pd.DataFrame:
    del modified_ns
    return _read_parquet_with_fallback(ALERTS_FILE)


def load_alerts() -> pd.DataFrame:
    """Load existing historical alert explanations (cached per file mtime)."""
    if not ALERTS_FILE.exists():
        raise HTTPException(
            status_code=503,
            detail="Historical alert explanation file is unavailable.",
        )

    try:
        return _load_alerts_cached(ALERTS_FILE.stat().st_mtime_ns)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to load historical alert data.",
        ) from exc


def json_safe(value):
    """Convert pandas/numpy scalar values into JSON-compatible values."""
    if value is None:
        return None
    if isinstance(value, (pd.Timestamp, datetime, date)):
        return value.isoformat()
    if hasattr(value, "item"):
        value = value.item()
    if value is None:
        return None
    if isinstance(value, (pd.Timestamp, datetime, date)):
        return value.isoformat()
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    return value


def records_to_json(df: pd.DataFrame) -> list[dict]:
    return [
        {key: json_safe(value) for key, value in row.items()}
        for row in df.to_dict(orient="records")
    ]


def _safe_table_count(conn, table_name: str) -> tuple[int, bool]:
    """Return (count, table_available) for a known live-pipeline table."""
    allowed = {
        "security_events",
        "live_event_processing",
        "security_alerts",
        "live_event_assessments",
    }
    if table_name not in allowed:
        return 0, False
    try:
        row = conn.execute(f"SELECT count(*) FROM {table_name}").fetchone()
        return int(row[0] if not isinstance(row, dict) else next(iter(row.values()))), True
    except psycopg.Error:
        conn.rollback()
        return 0, False


@app.get("/health", tags=["System"])
def health():
    database_status = "connected"
    live_events_count = 0
    live_processed_count = 0
    live_alerts_count = 0
    live_assessments_count = 0
    processing_table_available = False
    assessments_table_available = False

    try:
        with psycopg.connect(**DB_CONFIG) as conn:
            live_events_count, _events_available = _safe_table_count(
                conn, "security_events"
            )
            live_processed_count, processing_table_available = _safe_table_count(
                conn, "live_event_processing"
            )
            live_alerts_count, _alerts_available = _safe_table_count(
                conn, "security_alerts"
            )
            live_assessments_count, assessments_table_available = _safe_table_count(
                conn, "live_event_assessments"
            )
    except psycopg.Error:
        database_status = "unavailable"

    collector_health = system_channels()
    collector_active = collector_health["active_channels"] > 0
    collector_channels_active = collector_health["monitoring_channels"]
    collector_channels_total = collector_health["total_channels"]
    if collector_channels_active == collector_channels_total:
        collector_status = "operational"
    elif collector_channels_active or collector_health["delayed_channels"]:
        collector_status = "degraded"
    else:
        collector_status = "offline"

    # Compute pending events (ingested but not yet processed)
    pending_events_count = max(0, live_events_count - live_processed_count)

    last_collection_at = None
    last_processing_at = None
    last_assessment_at = None
    pending_assessments_count = 0
    oldest_pending_assessment_at = None
    pipeline_timestamp_error = None
    if database_status == "connected":
        try:
            with psycopg.connect(**DB_CONFIG, row_factory=dict_row) as conn:
                row = conn.execute(
                    "SELECT max(ingested_at) AS last FROM security_events"
                ).fetchone()
                if row and row["last"]:
                    last_collection_at = row["last"].isoformat() if hasattr(
                        row["last"], "isoformat"
                    ) else str(row["last"])

                if processing_table_available:
                    row2 = conn.execute(
                        "SELECT max(processed_at) AS last FROM live_event_processing"
                    ).fetchone()
                    if row2 and row2["last"]:
                        last_processing_at = row2["last"].isoformat() if hasattr(
                            row2["last"], "isoformat"
                        ) else str(row2["last"])

                if processing_table_available and assessments_table_available:
                    from src.live_processor.live_risk_engine import SCORABLE_EVENT_CATEGORIES

                    category_placeholders = ", ".join(
                        ["%s"] * len(SCORABLE_EVENT_CATEGORIES)
                    )
                    scorable_filter = (
                        "p.signal_status = 'REVIEW_SIGNAL' "
                        f"AND p.event_category IN ({category_placeholders})"
                    )
                    category_params = tuple(SCORABLE_EVENT_CATEGORIES)
                    row3 = conn.execute(
                        f"""
                        SELECT max(a.assessed_at) AS last,
                               (
                                   SELECT count(*)
                                   FROM live_event_processing p
                                   LEFT JOIN live_event_assessments a
                                       ON a.event_id = p.event_id
                                   WHERE {scorable_filter}
                                     AND a.event_id IS NULL
                               ) AS pending_count,
                               (
                                   SELECT min(e.event_timestamp)
                                   FROM live_event_processing p
                                   JOIN security_events e ON e.event_id = p.event_id
                                   LEFT JOIN live_event_assessments a
                                       ON a.event_id = p.event_id
                                   WHERE {scorable_filter}
                                     AND a.event_id IS NULL
                               ) AS oldest_pending
                        FROM live_event_assessments a
                        JOIN live_event_processing p ON p.event_id = a.event_id
                        WHERE {scorable_filter}
                        """,
                        (*category_params, *category_params, *category_params),
                    ).fetchone()
                    if row3:
                        if row3["last"]:
                            last_assessment_at = row3["last"].isoformat()
                        pending_assessments_count = row3["pending_count"] or 0
                        if row3["oldest_pending"]:
                            oldest_pending_assessment_at = row3[
                                "oldest_pending"
                            ].isoformat()
        except psycopg.Error as exc:
            pipeline_timestamp_error = (
                "Unable to retrieve live pipeline timestamps or assessment backlog."
            )
            print(f"{pipeline_timestamp_error} {exc}", flush=True)

    if database_status != "connected" or pipeline_timestamp_error:
        live_scoring_status = "unknown"
    elif not processing_table_available or not assessments_table_available:
        live_scoring_status = "not_configured"
    else:
        oldest_pending_age = None
        if oldest_pending_assessment_at:
            oldest_pending_age = max(
                0,
                (
                    datetime.now(timezone.utc)
                    - datetime.fromisoformat(oldest_pending_assessment_at)
                ).total_seconds(),
            )
        scoring_status = _pipeline_activity_status(
            datetime.fromisoformat(last_assessment_at) if last_assessment_at else None,
            datetime.now(timezone.utc),
            pending_assessments_count,
            oldest_pending_age,
        )
        live_scoring_status = scoring_status.lower().replace(" ", "_")
        if live_scoring_status == "not_configured":
            live_scoring_status = "idle"

    overall_status = "healthy"
    if database_status != "connected":
        overall_status = "degraded"
    elif (
        not processing_table_available
        or not assessments_table_available
        or pipeline_timestamp_error
        or live_scoring_status == "degraded"
        or _LIVE_PIPELINE_STATE["status"] == "degraded"
        or collector_status != "operational"
    ):
        overall_status = "degraded"

    return {
        "status": overall_status,
        "service": "insider-threat-detection-api",
        "database": database_status,
        "historical_alert_data_available": ALERTS_FILE.exists(),
        "live_scoring_status": live_scoring_status,
        "live_events_count": live_events_count,
        "live_processed_count": live_processed_count,
        "pending_events_count": pending_events_count,
        "live_alerts_count": live_alerts_count,
        "live_assessments_count": live_assessments_count,
        "pending_assessments_count": pending_assessments_count,
        "oldest_pending_assessment_at": oldest_pending_assessment_at,
        "live_processing_table_available": processing_table_available,
        "live_assessments_table_available": assessments_table_available,
        "collector_checkpoint_exists": collector_active,
        "collector_status": collector_status,
        "collector_channels_active": collector_channels_active,
        "collector_channels_total": collector_channels_total,
        "last_collection_at": last_collection_at,
        "last_processing_at": last_processing_at,
        "last_assessment_at": last_assessment_at,
        "pipeline_timestamp_error": pipeline_timestamp_error,
    }


COLLECTOR_HEARTBEAT_ACTIVE_SECONDS = 30
COLLECTOR_HEARTBEAT_TIMEOUT_SECONDS = 120
RECENT_CHECKPOINT_ACTIVITY_MINUTES = 5
PIPELINE_ACTIVITY_ACTIVE_SECONDS = 60 * 60


_LIVE_PIPELINE_POLL_SECONDS = 5
_LIVE_PIPELINE_STATE = {
    "status": "starting",
    "last_run_at": None,
    "last_error": None,
    "processed_count": 0,
    "pending_count": None,
    "assessed_count": 0,
    "alerts_count": 0,
}


def _process_live_pipeline_batch():
    from src.live_processor.event_processor import (
        BATCH_SIZE as PROCESSOR_BATCH_SIZE,
        process_batch,
    )
    from src.live_processor.live_risk_engine import (
        BATCH_SIZE as RISK_ASSESSMENT_BATCH_SIZE,
        run_assessment,
    )

    with psycopg.connect(**DB_CONFIG, row_factory=dict_row) as conn:
        processed_count = process_batch(conn)
        pending_count = conn.execute(
            """
            SELECT count(*) AS pending_count
            FROM security_events AS e
            LEFT JOIN live_event_processing AS p ON p.event_id = e.event_id
            WHERE p.event_id IS NULL
            """
        ).fetchone()["pending_count"]

    assessment_batches = (
        run_assessment(
            persist=True,
            limit=RISK_ASSESSMENT_BATCH_SIZE,
            oldest_first=True,
        ),
        run_assessment(
            persist=True,
            limit=min(PROCESSOR_BATCH_SIZE, RISK_ASSESSMENT_BATCH_SIZE),
            oldest_first=False,
        ),
    )

    return {
        "processed_count": processed_count,
        "pending_count": pending_count,
        "assessed_count": sum(
            batch["assessments_saved"] for batch in assessment_batches
        ),
        "alerts_count": sum(
            batch["alerts_persisted"] for batch in assessment_batches
        ),
    }


async def _live_pipeline_worker():
    while True:
        try:
            result = await asyncio.to_thread(_process_live_pipeline_batch)
            _LIVE_PIPELINE_STATE.update(
                status="operational",
                last_run_at=datetime.now(timezone.utc),
                last_error=None,
                **result,
            )
        except Exception as exc:
            _LIVE_PIPELINE_STATE.update(
                status="degraded",
                last_run_at=datetime.now(timezone.utc),
                last_error=str(exc),
            )
            print(f"Live pipeline background pass failed: {exc}", flush=True)
        await asyncio.sleep(_LIVE_PIPELINE_POLL_SECONDS)


def _collector_channel_status(
    heartbeat_status: str,
    checkpoint_exists: bool,
    age_minutes: Optional[float],
    needs_admin: bool,
):
    if heartbeat_status != "not_running":
        return heartbeat_status
    if needs_admin and not checkpoint_exists:
        return "requires_admin"
    if (
        checkpoint_exists
        and age_minutes is not None
        and age_minutes <= RECENT_CHECKPOINT_ACTIVITY_MINUTES
    ):
        return "recent_activity"
    return "not_running"


def _read_collector_heartbeat(outputs_dir: Path, prefix: str, now: datetime):
    heartbeat_file = outputs_dir / f"{prefix}_heartbeat.txt"
    try:
        last_seen = datetime.fromtimestamp(heartbeat_file.stat().st_mtime, tz=timezone.utc)
    except FileNotFoundError:
        return {"status": "not_running", "last_seen": None, "age_seconds": None}
    except OSError:
        return {"status": "unknown", "last_seen": None, "age_seconds": None}

    age_seconds = max(0, (now - last_seen).total_seconds())
    if age_seconds <= COLLECTOR_HEARTBEAT_ACTIVE_SECONDS:
        status = "monitoring"
    elif age_seconds <= COLLECTOR_HEARTBEAT_TIMEOUT_SECONDS:
        status = "delayed"
    else:
        status = "stopped"

    return {
        "status": status,
        "last_seen": last_seen,
        "age_seconds": round(age_seconds, 1),
    }


def _pipeline_activity_status(
    last_activity: Optional[datetime],
    now: datetime,
    pending_count: int = 0,
    pending_age_seconds: Optional[float] = None,
):
    if (
        pending_count
        and pending_age_seconds is not None
        and pending_age_seconds >= PIPELINE_ACTIVITY_ACTIVE_SECONDS
    ):
        return "Degraded"
    if last_activity is None:
        return "Degraded" if pending_count else "Not configured"

    age_seconds = max(0, (now - last_activity).total_seconds())
    if pending_count and age_seconds >= PIPELINE_ACTIVITY_ACTIVE_SECONDS:
        return "Degraded"
    if age_seconds < PIPELINE_ACTIVITY_ACTIVE_SECONDS:
        return "Operational"
    return "Idle"


@app.get("/api/system/health", tags=["System"])
def system_health():
    """
    Per-component operational health for the System Status dashboard.
    Each component reports status, last_check, metric, and description.
    Never exposes DB credentials.
    """
    now = datetime.now(timezone.utc)
    components = {}

    # 1. Backend API (always operational if this endpoint is reachable)
    components["backend_api"] = {
        "name": "Backend API",
        "status": "Operational",
        "description": "FastAPI application serving detection and analytics endpoints.",
        "metric": "API v1.3.0",
        "last_check": now.isoformat(),
        "error": None,
    }

    # 2. PostgreSQL Database
    db_status = "Offline"
    db_metric = "No connection"
    db_error = None
    db_events = 0
    db_alerts = 0
    try:
        with psycopg.connect(**{**DB_CONFIG, "connect_timeout": 3}) as conn:
            row = conn.execute(
                "SELECT (SELECT count(*) FROM security_events) AS ev, "
                "(SELECT count(*) FROM security_alerts) AS al"
            ).fetchone()
            db_events = row[0] if not isinstance(row, dict) else row["ev"]
            db_alerts = row[1] if not isinstance(row, dict) else row["al"]
            db_status = "Operational"
            db_metric = f"{db_events:,} events · {db_alerts:,} alerts"
    except psycopg.Error as exc:
        db_status = "Offline"
        db_error = "Database connection failed"
    components["postgresql"] = {
        "name": "PostgreSQL Database",
        "status": db_status,
        "description": "Primary data store for live security events and alerts (port 5434).",
        "metric": db_metric,
        "last_check": now.isoformat(),
        "error": db_error,
    }

    # 3. Windows Event Collector — check all multi-channel checkpoint files
    # The multi-channel collector (collect_events.ps1) uses per-channel checkpoint files.
    # Legacy collect_system_events.ps1 uses system_event_checkpoint.txt.
    _CHANNEL_CHECKPOINTS = {
        "System": "System_checkpoint.txt",
        "Security": "Security_checkpoint.txt",
        "KernelPnP": "KernelPnP_checkpoint.txt",
        "DeviceSetup": "DeviceSetup_checkpoint.txt",
        "DriverFrameworks": "DriverFrameworks_checkpoint.txt",
    }
    _LEGACY_CHECKPOINT = "system_event_checkpoint.txt"

    outputs_dir = PROJECT_ROOT / "data" / "outputs"
    checkpoint_channels = []
    monitored_channels = []
    delayed_channels = []
    heartbeat_states = {}
    newest_checkpoint_mtime = None

    for ch_name, ch_file in _CHANNEL_CHECKPOINTS.items():
        cp = outputs_dir / ch_file
        if cp.exists():
            checkpoint_channels.append(ch_name)
            try:
                mtime = datetime.fromtimestamp(cp.stat().st_mtime, tz=timezone.utc)
                if newest_checkpoint_mtime is None or mtime > newest_checkpoint_mtime:
                    newest_checkpoint_mtime = mtime
            except OSError:
                pass

        heartbeat = _read_collector_heartbeat(outputs_dir, ch_name, now)
        heartbeat_states[ch_name] = heartbeat
        if heartbeat["status"] == "monitoring":
            monitored_channels.append(ch_name)
        elif heartbeat["status"] == "delayed":
            delayed_channels.append(ch_name)

    # Also consider the legacy checkpoint if no multi-channel ones found
    if not checkpoint_channels:
        legacy_cp = outputs_dir / _LEGACY_CHECKPOINT
        if legacy_cp.exists():
            checkpoint_channels = ["System (legacy)"]
            try:
                newest_checkpoint_mtime = datetime.fromtimestamp(
                    legacy_cp.stat().st_mtime, tz=timezone.utc
                )
            except OSError:
                pass

    collector_status = "Not configured"
    collector_metric = "No checkpoint files found"
    collector_error = None
    heartbeat_ages = [
        state["age_seconds"]
        for state in heartbeat_states.values()
        if state["age_seconds"] is not None
    ]
    newest_heartbeat_age = min(heartbeat_ages) if heartbeat_ages else None
    missing_channels = [
        name for name, state in heartbeat_states.items()
        if state["status"] not in ("monitoring", "delayed")
    ]
    checkpoint_summary = f"{len(checkpoint_channels)}/5 checkpoints"
    checkpoint_age_summary = None
    checkpoint_age_minutes = None
    if newest_checkpoint_mtime is not None:
        checkpoint_age_minutes = max(
            0, (now - newest_checkpoint_mtime).total_seconds() / 60
        )
        if checkpoint_age_minutes < 60:
            checkpoint_age_summary = (
                f"checkpoint last advanced {int(checkpoint_age_minutes)}m ago"
            )
        else:
            checkpoint_age_summary = (
                f"checkpoint last advanced {int(checkpoint_age_minutes / 60)}h ago"
            )

    if newest_heartbeat_age is None:
        if checkpoint_channels:
            if (
                checkpoint_age_minutes is not None
                and checkpoint_age_minutes <= RECENT_CHECKPOINT_ACTIVITY_MINUTES
            ):
                collector_status = "Degraded"
                collector_metric = (
                    f"Recent collection activity · no continuous heartbeat · "
                    f"{checkpoint_summary}"
                )
                collector_error = (
                    "Recent checkpoints do not confirm continuous collector polling."
                )
            else:
                collector_status = "Offline"
                collector_metric = (
                    f"Collector not running · {checkpoint_age_summary} · {checkpoint_summary}"
                    if checkpoint_age_summary
                    else f"Collector not running · {checkpoint_summary}"
                )
                collector_error = "No collector polling heartbeat has been received."
        else:
            collector_metric = "No collector heartbeat or checkpoint files"
    elif newest_heartbeat_age > COLLECTOR_HEARTBEAT_TIMEOUT_SECONDS:
        collector_status = "Offline"
        collector_metric = (
            f"Collector stopped · last poll {int(newest_heartbeat_age / 60)}m ago · "
            f"{checkpoint_summary}"
        )
        collector_error = "Collector heartbeat expired."
    else:
        monitored_count = len(monitored_channels)
        missing_summary = ""
        if "Security" in missing_channels:
            missing_summary = " · Security requires administrator access"
        elif missing_channels:
            missing_summary = f" · {', '.join(missing_channels)} not polling"

        if newest_heartbeat_age > COLLECTOR_HEARTBEAT_ACTIVE_SECONDS:
            collector_status = "Degraded"
            collector_error = "Collector heartbeat is delayed."
        elif missing_channels or delayed_channels:
            collector_status = "Degraded"
            if missing_channels:
                collector_error = "One or more event channels are not being polled."
            else:
                collector_error = "One or more channel heartbeats are delayed."
        else:
            collector_status = "Operational"

        collector_metric = (
            f"Polling {monitored_count}/{len(_CHANNEL_CHECKPOINTS)} channels · "
            f"heartbeat {int(newest_heartbeat_age)}s ago{missing_summary}"
        )

    components["collector"] = {
        "name": "Windows Event Collector",
        "status": collector_status,
        "description": "PowerShell multi-channel collector (System, Security, KernelPnP, DeviceSetup, DriverFrameworks).",
        "metric": collector_metric,
        "last_check": now.isoformat(),
        "error": collector_error,
        "active_channels": monitored_channels,
        "delayed_channels": delayed_channels,
        "checkpoint_channels": checkpoint_channels,
        "channel_count": len(monitored_channels),
        "last_heartbeat_age_seconds": newest_heartbeat_age,
    }

    # 4. Live Event Processor
    processor_status = "Not configured"
    processor_metric = "No processed events"
    processor_error = None
    if db_status == "Operational":
        try:
            with psycopg.connect(**DB_CONFIG, row_factory=dict_row) as conn:
                row = conn.execute(
                    "SELECT count(p.event_id) AS n, max(p.processed_at) AS last, "
                    "count(*) FILTER (WHERE p.event_id IS NULL) AS pending, "
                    "min(e.event_timestamp) FILTER (WHERE p.event_id IS NULL) AS oldest_pending "
                    "FROM security_events e "
                    "LEFT JOIN live_event_processing p ON p.event_id = e.event_id"
                ).fetchone()
                count = row["n"] or 0
                last = row["last"]
                pending_count = row["pending"] or 0
                oldest_pending = row["oldest_pending"]
                pending_age_seconds = (
                    max(0, (now - oldest_pending).total_seconds())
                    if oldest_pending
                    else None
                )
                processor_status = _pipeline_activity_status(
                    last,
                    now,
                    pending_count,
                    pending_age_seconds,
                )
                if last and pending_count:
                    age_min = (now - last).total_seconds() / 60
                    age_label = f"{int(age_min)}m ago" if age_min < 60 else f"{int(age_min / 60)}h ago"
                    pending_label = (
                        f"oldest pending {int(pending_age_seconds / 3600)}h ago"
                        if pending_age_seconds is not None
                        and pending_age_seconds >= 3600
                        else None
                    )
                    processor_metric = (
                        f"{count:,} processed · {pending_count:,} pending"
                        f"{' · ' + pending_label if pending_label else ''} · last {age_label}"
                    )
                    if processor_status == "Degraded":
                        processor_error = (
                            "Pending events are more than one hour old; the processing "
                            "queue is behind."
                        )
                elif last:
                    age_min = (now - last).total_seconds() / 60
                    age_label = f"{int(age_min)}m ago" if age_min < 60 else f"{int(age_min / 60)}h ago"
                    processor_metric = (
                        f"No pending events · {count:,} processed · last {age_label}"
                        if processor_status == "Idle"
                        else f"{count:,} events processed · last {age_label}"
                    )
                elif pending_count:
                    processor_metric = f"{pending_count:,} events pending processing"
                    processor_error = "Events are waiting for the processor."
                else:
                    processor_metric = "No events processed yet"
                if _LIVE_PIPELINE_STATE["status"] == "degraded":
                    processor_status = "Degraded"
                    processor_error = (
                        "Background pipeline pass failed: "
                        + (_LIVE_PIPELINE_STATE["last_error"] or "error unavailable")
                    )
        except psycopg.Error as exc:
            processor_status = "Degraded"
            processor_error = "Could not query processing table"
    components["event_processor"] = {
        "name": "Live Event Processor",
        "status": processor_status,
        "description": "Classifies collected Windows events into activity categories and review signals.",
        "metric": processor_metric,
        "last_check": now.isoformat(),
        "error": processor_error,
    }

    # 5. Live Risk Engine
    engine_status = "Not configured"
    engine_metric = "No assessments"
    engine_error = None
    if db_status == "Operational":
        try:
            from src.live_processor.live_risk_engine import SCORABLE_EVENT_CATEGORIES

            category_placeholders = ", ".join(
                ["%s"] * len(SCORABLE_EVENT_CATEGORIES)
            )
            scorable_filter = (
                "p.signal_status = 'REVIEW_SIGNAL' "
                f"AND p.event_category IN ({category_placeholders})"
            )
            category_params = tuple(SCORABLE_EVENT_CATEGORIES)
            with psycopg.connect(**DB_CONFIG, row_factory=dict_row) as conn:
                row = conn.execute(
                    f"""
                    SELECT count(*) AS n,
                           max(a.assessed_at) AS last,
                           count(*) FILTER (WHERE a.risk_level = 'HIGH') AS hi,
                           count(*) FILTER (WHERE a.risk_level = 'MEDIUM') AS med,
                           (
                               SELECT count(*)
                               FROM live_event_processing p
                               LEFT JOIN live_event_assessments a
                                   ON a.event_id = p.event_id
                               WHERE {scorable_filter}
                                 AND a.event_id IS NULL
                           ) AS awaiting,
                           (
                               SELECT min(e.event_timestamp)
                               FROM live_event_processing p
                               JOIN security_events e ON e.event_id = p.event_id
                               LEFT JOIN live_event_assessments a
                                   ON a.event_id = p.event_id
                               WHERE {scorable_filter}
                                 AND a.event_id IS NULL
                           ) AS oldest_awaiting
                    FROM live_event_assessments a
                    JOIN live_event_processing p ON p.event_id = a.event_id
                    WHERE {scorable_filter}
                    """,
                    (*category_params, *category_params, *category_params),
                ).fetchone()
                count = row["n"] or 0
                last = row["last"]
                hi = row["hi"] or 0
                med = row["med"] or 0
                awaiting_count = row["awaiting"] or 0
                oldest_awaiting = row["oldest_awaiting"]
                awaiting_age_seconds = (
                    max(0, (now - oldest_awaiting).total_seconds())
                    if oldest_awaiting
                    else None
                )
                if last:
                    age_min = (now - last).total_seconds() / 60
                    engine_status = _pipeline_activity_status(last, now)
                    if (
                        awaiting_count
                        and awaiting_age_seconds is not None
                        and awaiting_age_seconds >= PIPELINE_ACTIVITY_ACTIVE_SECONDS
                    ):
                        engine_status = "Degraded"
                    age_label = f"{int(age_min)}m ago" if age_min < 60 else f"{int(age_min / 60)}h ago"
                    engine_metric = (
                        f"{count:,} assessed · {hi} HIGH · {med} MEDIUM"
                        f"{f' · {awaiting_count:,} awaiting assessment' if awaiting_count else ''}"
                        f" · last run {age_label}"
                    )
                    if engine_status == "Degraded":
                        engine_error = (
                            "Processed events are more than one hour old and still "
                            "awaiting risk assessment."
                        )
                elif count == 0:
                    engine_status = "Not configured"
                    engine_metric = "No assessments yet"
        except psycopg.Error as exc:
            engine_status = "Degraded"
            engine_error = "Could not query assessments table"
    components["risk_engine"] = {
        "name": "Live Risk Engine",
        "status": engine_status,
        "description": "Scores supported Windows service, logon, device, and file review signals (LIVE_WINDOWS_SERVICE_RULE).",
        "metric": engine_metric,
        "last_check": now.isoformat(),
        "error": engine_error,
    }

    # 6. Frontend (the backend cannot independently probe the browser app)
    components["frontend"] = {
        "name": "Frontend Application",
        "status": "Not configured",
        "description": "Frontend availability is not checked by the backend.",
        "metric": "No frontend health probe configured",
        "last_check": now.isoformat(),
        "error": None,
    }

    # Overall status
    statuses = [c["status"] for c in components.values()]
    if "Offline" in statuses:
        overall = "Degraded"
    elif "Degraded" in statuses:
        overall = "Degraded"
    elif all(s in ("Operational", "Idle", "Not configured") for s in statuses):
        overall = "Operational"
    else:
        overall = "Unknown"

    return {
        "overall_status": overall,
        "checked_at": now.isoformat(),
        "components": components,
    }


@app.get("/api/summary", tags=["Alerts"])
def summary():
    """Summary of the existing historical alert output."""
    df = load_alerts()

    if "risk_level" not in df.columns:
        raise HTTPException(
            status_code=500,
            detail="Historical data does not contain risk_level.",
        )

    risk_counts = (
        df["risk_level"]
        .fillna("UNKNOWN")
        .astype(str)
        .value_counts()
        .to_dict()
    )

    return {
        "total_records": len(df),
        "risk_level_counts": risk_counts,
        "data_source": str(ALERTS_FILE.relative_to(PROJECT_ROOT)),
        "mode": "historical_batch_results",
    }


@app.get("/api/alerts", tags=["Historical Alerts"])
def list_alerts(
    risk_level: Optional[str] = Query(
        default=None,
        pattern="^(LOW|MEDIUM|HIGH)$",
    ),
    search: Optional[str] = Query(default=None, min_length=1, max_length=100),
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    """Historical CERT supervisor alerts. Separate from live Windows alerts."""
    df = load_alerts()

    if current_user["role"] == "employee":
        cert_user_id = current_user.get("cert_user_id")
        if not cert_user_id:
            df = df.iloc[0:0]
        elif "user" in df.columns:
            df = df[
                df["user"].astype(str).str.upper()
                == str(cert_user_id).strip().upper()
            ]

    if risk_level and "risk_level" in df.columns:
        df = df[
            df["risk_level"].astype(str).str.upper() == risk_level
        ]

    if search and "user" in df.columns:
        needle = search.casefold()
        user_match = df["user"].astype(str).str.casefold().str.contains(
            needle, regex=False, na=False
        )
        explanation_match = (
            df["explanation"].astype(str).str.casefold().str.contains(
                needle, regex=False, na=False
            )
            if "explanation" in df.columns
            else False
        )
        df = df[user_match | explanation_match]

    if (date_from or date_to) and "day" in df.columns:
        days = pd.to_datetime(df["day"], errors="coerce").dt.date
        if date_from:
            df = df[days >= date_from]
            days = pd.to_datetime(df["day"], errors="coerce").dt.date
        if date_to:
            df = df[days <= date_to]

    total = len(df)
    df = df.iloc[offset:offset + limit]
    alerts = records_to_json(df)
    for alert in alerts:
        alert["source"] = "historical"
        alert["scoring_mode"] = "HISTORICAL_CERT_SUPERVISOR"

    return {
        "source": "historical",
        "scoring_mode": "HISTORICAL_CERT_SUPERVISOR",
        "total": total,
        "limit": limit,
        "offset": offset,
        "alerts": alerts,
    }


@app.get(
    "/api/alerts/{user_id}/{event_day}",
    tags=["Historical Investigation"],
)
def get_user_day_alert(
    user_id: str,
    event_day: date,
    current_user: dict = Depends(get_current_user),
):
    df = load_alerts()
    if current_user["role"] == "employee":
        cert_user_id = current_user.get("cert_user_id")
        if not cert_user_id:
            raise HTTPException(status_code=403, detail="No verified historical CERT identity is mapped to this account.")
        if str(cert_user_id).strip().upper() != user_id.strip().upper():
            raise HTTPException(status_code=403, detail="You can only access your own historical alerts.")

    required = {"user", "day"}
    if not required.issubset(df.columns):
        raise HTTPException(
            status_code=500,
            detail="Expected user and day columns were not found.",
        )

    user_match = df["user"].astype(str) == user_id
    day_match = (
        pd.to_datetime(df["day"], errors="coerce").dt.date == event_day
    )
    matches = df[user_match & day_match]

    if matches.empty:
        raise HTTPException(
            status_code=404,
            detail=f"No alert found for user '{user_id}' on day '{event_day}'.",
        )

    return records_to_json(matches)[0]


@app.post("/api/events", tags=["Database Events"], status_code=201)
def create_event(event: SecurityEventIn):
    timestamp = event.event_timestamp

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)

    # Source prefixes with partial unique indexes for deduplication
    KNOWN_PREFIXES = ("System-", "Security-", "KernelPnP-", "DeviceSetup-", "DriverFrameworks-")

    source_prefix = None
    if event.source_event_id:
        for pfx in KNOWN_PREFIXES:
            if event.source_event_id.startswith(pfx):
                source_prefix = pfx
                break

    if source_prefix:
        # Use ON CONFLICT with the partial unique index for this prefix
        # Note: In psycopg3, literal % must be escaped as %% in query strings with parameters
        sql = f"""
            INSERT INTO security_events (
                source_event_id, event_timestamp, host_name, user_name,
                event_source, event_type, event_code, details
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (source_event_id)
                WHERE source_event_id LIKE '{source_prefix}%%'
            DO NOTHING
            RETURNING event_id, ingested_at
        """
    else:
        sql = """
            INSERT INTO security_events (
                source_event_id, event_timestamp, host_name, user_name,
                event_source, event_type, event_code, details
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING event_id, ingested_at
        """

    params = (
        event.source_event_id,
        timestamp,
        event.host_name,
        event.user_name,
        event.event_source,
        event.event_type,
        event.event_code,
        Jsonb(event.details),
    )

    try:
        with get_connection() as conn:
            row = conn.execute(sql, params).fetchone()

            if row is None and source_prefix:
                row = conn.execute(
                    """
                    SELECT event_id, ingested_at
                    FROM security_events
                    WHERE source_event_id = %s
                    """,
                    (event.source_event_id,),
                ).fetchone()

                if row is None:
                    raise HTTPException(
                        status_code=500,
                        detail="Unable to retrieve the existing security event.",
                    )

                return {
                    "message": "Duplicate event skipped; existing event retained.",
                    "event_id": row["event_id"],
                    "ingested_at": row["ingested_at"],
                    "duplicate": True,
                }

    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to store the security event.",
        ) from exc

    return {
        "message": "Event stored successfully.",
        "event_id": row["event_id"],
        "ingested_at": row["ingested_at"],
        "duplicate": False,
    }


@app.get("/api/events", tags=["Database Events"])
def list_events(
    user_name: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    sql = """
        SELECT event_id, source_event_id, event_timestamp, ingested_at,
               host_name, user_name, event_source, event_type,
               event_code, details
        FROM security_events
    """
    params = []

    if current_user["role"] == "employee":
        identifier = current_user.get("monitored_username") or current_user.get("employee_id")
        if not identifier:
            return {"limit": limit, "offset": offset, "events": []}
        sql += " WHERE (LOWER(user_name) = LOWER(%s) OR LOWER(SPLIT_PART(user_name, CHR(92), 2)) = LOWER(%s))"
        params.extend([identifier, identifier.rsplit("\\", 1)[-1]])
    elif user_name:
        sql += " WHERE user_name = %s"
        params.append(user_name)

    sql += " ORDER BY ingested_at DESC LIMIT %s OFFSET %s"
    params.extend([limit, offset])

    try:
        with get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve security events.",
        ) from exc

    return {
        "limit": limit,
        "offset": offset,
        "events": rows,
    }


@app.get("/api/alerts/db", tags=["Database Alerts"])
def list_database_alerts(
    risk_level: Optional[str] = Query(
        default=None,
        pattern="^(LOW|MEDIUM|HIGH)$",
    ),
    status: Optional[str] = Query(
        default=None,
        pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$",
    ),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    sql = """
        SELECT a.alert_id, a.event_id, a.user_name, a.detected_at,
               COALESCE(ass.risk_score, a.risk_score) AS risk_score,
               COALESCE(ass.risk_level, a.risk_level) AS risk_level,
               COALESCE(ass.priority, a.priority) AS priority,
               COALESCE(ass.scoring_reason, a.explanation) AS explanation,
               COALESCE(ass.recommended_action, a.recommended_action) AS recommended_action,
               a.risk_score AS alert_risk_score,
               a.risk_level AS alert_risk_level,
               a.agent_evidence, a.status,
               e.event_code, e.event_source, p.event_category
        FROM security_alerts AS a
        LEFT JOIN security_events AS e ON e.event_id = a.event_id
        LEFT JOIN live_event_processing AS p ON p.event_id = a.event_id
        LEFT JOIN live_event_assessments AS ass ON ass.event_id = a.event_id
        WHERE 1=1
    """
    params = []

    if current_user["role"] == "employee":
        identifier = current_user.get("monitored_username") or current_user.get("employee_id")
        if not identifier:
            return {"limit": limit, "offset": offset, "count": 0, "alerts": []}
        sql += (
            " AND (LOWER(a.user_name) = LOWER(%s) "
            "OR LOWER(SPLIT_PART(a.user_name, CHR(92), 2)) = LOWER(%s))"
        )
        params.extend([identifier, identifier.rsplit("\\", 1)[-1]])

    if risk_level:
        sql += " AND COALESCE(ass.risk_level, a.risk_level) = %s"
        params.append(risk_level)

    if status:
        sql += " AND a.status = %s"
        params.append(status)

    sql += " ORDER BY a.detected_at DESC, a.alert_id DESC LIMIT %s OFFSET %s"
    params.extend([limit, offset])

    try:
        with get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve database alerts.",
        ) from exc

    return {
        "limit": limit,
        "offset": offset,
        "count": len(rows),
        "alerts": rows,
    }


@app.patch("/api/alerts/db/{alert_id}/status", tags=["Database Alerts"])
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    current_user: dict = Depends(require_role("admin")),
):
    """Update status of a persisted security alert (Incident Management)."""
    try:
        with get_connection() as conn:
            row = conn.execute(
                """
                UPDATE security_alerts
                SET status = %s
                WHERE alert_id = %s
                RETURNING alert_id, event_id, user_name, risk_score,
                          risk_level, priority, explanation, recommended_action,
                          agent_evidence, status, detected_at
                """,
                (body.status, alert_id),
            ).fetchone()

            if not row:
                raise HTTPException(status_code=404, detail=f"Alert ID {alert_id} not found.")

            conn.commit()
            return {
                "message": f"Alert {alert_id} status updated to {body.status}.",
                "alert": row,
            }
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=500, detail="Database update error.") from exc


@app.get("/api/live/events", tags=["Live Monitoring"])
def list_live_events(
    limit: int = Query(default=100, ge=1, le=500),
    event_category: Optional[str] = Query(
        default=None,
        pattern="^(FILE_ACTIVITY|DEVICE_ACTIVITY|NETWORK_CONNECTION|NETWORK_BLOCKED|LOGON_SUCCESS|LOGON_FAILURE)$",
    ),
):
    """Return collected Windows events, optionally filtered by live activity category."""

    sql = """
        SELECT
            e.event_id,
            e.source_event_id,
            e.event_timestamp,
            e.ingested_at,
            e.host_name,
            e.user_name,
            e.event_source,
            e.event_type,
            e.event_code,
            e.details,
            p.processed_at,
            p.event_category,
            p.signal_status,
            p.classification_reason,
            p.evidence,
            ass.risk_score,
            ass.risk_level,
            ass.extracted_evidence
        FROM security_events AS e
        LEFT JOIN live_event_processing AS p
            ON p.event_id = e.event_id
        LEFT JOIN live_event_assessments AS ass
            ON ass.event_id = e.event_id
    """
    params = []
    if event_category == "FILE_ACTIVITY":
        sql += """
            WHERE p.event_category = %s
               OR (
                   e.event_code IN ('4663', '4656')
                   AND e.event_source = 'Microsoft-Windows-Security-Auditing'
               )
        """
        params.append(event_category)
    elif event_category in (
        "DEVICE_ACTIVITY",
        "NETWORK_CONNECTION",
        "NETWORK_BLOCKED",
        "LOGON_SUCCESS",
        "LOGON_FAILURE",
    ):
        sql += " WHERE p.event_category = %s"
        params.append(event_category)
    sql += " ORDER BY e.event_timestamp DESC, e.event_id DESC LIMIT %s"
    params.append(limit)

    try:
        with psycopg.connect(
            **DB_CONFIG,
            row_factory=dict_row,
        ) as conn:
            rows = conn.execute(sql, params).fetchall()

        return {
            "count": len(rows),
            "events": rows,
            "source": "PostgreSQL",
        }

    except psycopg.Error as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve live Windows events.",
        ) from exc


@app.post("/api/live/assess", tags=["Live Monitoring"])
def trigger_live_assessment(persist: bool = Query(default=True)):
    """Trigger the live risk scoring engine on collected Windows events."""
    try:
        from src.live_processor.live_risk_engine import run_assessment
        summary = run_assessment(persist=persist)
        return {
            "message": "Live assessment completed successfully.",
            "mode": "persistence" if persist else "read_only",
            "summary": {
                "events_examined": summary["events_examined"],
                "high_risk_count": summary["high_risk_count"],
                "medium_risk_count": summary["medium_risk_count"],
                "low_risk_count": summary["low_risk_count"],
                "not_assessed_count": summary["not_assessed_count"],
                "events_with_correlation": summary["events_with_correlation"],
                "assessments_saved": summary["assessments_saved"],
                "alerts_persisted": summary["alerts_persisted"],
                "duplicates_skipped": summary["duplicates_skipped"],
            },
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Live assessment error: {str(exc)}")


@app.post("/api/live/collect", tags=["Live Monitoring"])
def trigger_live_collection():
    """
    Run an on-demand Windows event collection, processing, and assessment pass.
    """
    import subprocess

    collector_script = PROJECT_ROOT / "src" / "collector" / "collect_events.ps1"
    collector = {
        "status": "failed",
        "exit_code": None,
        "security_channel": "unknown",
        "new_events_collected": 0,
        "message": "Collector did not run.",
    }

    try:
        cmd = [
            "powershell",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(collector_script),
            "-Once",
            "-BatchSize",
            "50",
        ]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        collector = _collector_run_summary(
            result.returncode,
            result.stdout or "",
            result.stderr or "",
        )
    except subprocess.TimeoutExpired:
        collector["message"] = "Collector timed out after 30 seconds."
    except OSError:
        collector["message"] = "Could not start PowerShell collector; inspect backend logs."

    processed_count = 0
    pending_event_count = None
    processor_status = "completed"
    try:
        from src.live_processor.event_processor import (
            BATCH_SIZE as PROCESSOR_BATCH_SIZE,
            initialize_processor_table,
            process_batch,
        )
        with psycopg.connect(**DB_CONFIG, row_factory=dict_row) as conn:
            initialize_processor_table(conn)
            processed_count, _ = _drain_processor_batches(
                conn,
                process_batch,
                batch_size=PROCESSOR_BATCH_SIZE,
            )
            pending_event_count = conn.execute(
                """
                SELECT count(*) AS pending_count
                FROM security_events AS e
                LEFT JOIN live_event_processing AS p
                    ON p.event_id = e.event_id
                WHERE p.event_id IS NULL
                """
            ).fetchone()["pending_count"]
        if pending_event_count:
            processor_status = "partial"
    except Exception as exc:
        print(f"Processor pass warning: {exc}", flush=True)
        processor_status = "failed"

    summary = {}
    assessment_status = "completed"
    try:
        from src.live_processor.live_risk_engine import run_assessment
        assessment_res = run_assessment(persist=True)
        summary = {
            "events_examined": assessment_res["events_examined"],
            "assessments_saved": assessment_res["assessments_saved"],
            "alerts_persisted": assessment_res["alerts_persisted"],
            "duplicates_skipped": assessment_res["duplicates_skipped"],
            "high_risk_count": assessment_res["high_risk_count"],
            "medium_risk_count": assessment_res["medium_risk_count"],
            "low_risk_count": assessment_res["low_risk_count"],
            "not_assessed_count": assessment_res["not_assessed_count"],
        }
    except Exception as exc:
        print(f"Assessment pass warning: {exc}", flush=True)
        assessment_status = "failed"

    total_events = None
    total_alerts = None
    file_event_count = None
    database_status = "completed"
    try:
        with psycopg.connect(**DB_CONFIG) as conn:
            cur = conn.cursor()
            cur.execute("SELECT count(*) FROM security_events")
            total_events = cur.fetchone()[0]
            cur.execute("SELECT count(*) FROM security_alerts")
            total_alerts = cur.fetchone()[0]
            cur.execute(
                """
                SELECT count(*)
                FROM security_events AS e
                LEFT JOIN live_event_processing AS p
                    ON p.event_id = e.event_id
                WHERE p.event_category = 'FILE_ACTIVITY'
                   OR (
                       e.event_code IN ('4663', '4656')
                       AND e.event_source = 'Microsoft-Windows-Security-Auditing'
                   )
                """
            )
            file_event_count = cur.fetchone()[0]
    except Exception as exc:
        print(f"Collection count query warning: {exc}", flush=True)
        database_status = "failed"

    return {
        "message": "On-demand collection and assessment attempt finished; check each stage status.",
        "collector_script": "collect_events.ps1",
        "collector": collector,
        "processor_status": processor_status,
        "pending_event_count": pending_event_count,
        "assessment_status": assessment_status,
        "database_status": database_status,
        "new_events_processed": processed_count,
        "assessment_summary": summary,
        "total_security_events": total_events,
        "total_security_alerts": total_alerts,
        "file_event_count": file_event_count,
    }


def _drain_processor_batches(conn, process_batch, batch_size, max_batches=10):
    """Process pending events in bounded batches so recent events are not left queued."""

    processed_count = 0
    for _ in range(max_batches):
        batch_count = process_batch(conn)
        processed_count += batch_count
        if batch_count < batch_size:
            return processed_count, False
    return processed_count, True


def _collector_run_summary(return_code, stdout, stderr):
    """Report whether a collector pass ran and whether Security was accessible."""

    output = f"{stdout}\n{stderr}"
    security_skipped = re.search(
        r"\[Security\]\s+SKIPPED\s+-\s+requires elevation",
        output,
        re.IGNORECASE,
    )
    security_unavailable = re.search(
        r"\[Security\]\s+UNAVAILABLE",
        output,
        re.IGNORECASE,
    )
    security_active = re.search(r"\[Security\]\s+ACTIVE", output, re.IGNORECASE)
    collected_counts = re.findall(
        r"Collected\s+(\d+)\s+new event\(s\)",
        output,
        re.IGNORECASE,
    )
    summary = {
        "status": "completed",
        "exit_code": return_code,
        "security_channel": "unknown",
        "new_events_collected": int(collected_counts[-1]) if collected_counts else 0,
        "message": "Collector pass completed.",
    }

    if return_code != 0:
        summary["status"] = "failed"
        summary["message"] = (
            (stderr.strip() or stdout.strip() or "Collector exited with an error.")[-500:]
        )
    elif security_skipped:
        summary["status"] = "partial"
        summary["message"] = (
            "Security log was skipped because this backend process is not elevated."
        )
    elif security_unavailable:
        summary["status"] = "partial"
        summary["message"] = "Windows Security log is not accessible to this collector."
    elif not security_active:
        summary["status"] = "partial"
        summary["message"] = "Collector did not confirm that the Security channel is active."

    if security_active:
        summary["security_channel"] = "active"
    elif security_skipped:
        summary["security_channel"] = "requires_admin"
    elif security_unavailable:
        summary["security_channel"] = "unavailable"

    return summary


@app.get("/api/system/channels", tags=["System"])
def system_channels():
    """
    Per-channel polling heartbeat and event checkpoint status for the collector.
    This is a read-only diagnostic endpoint.
    """
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    outputs_dir = PROJECT_ROOT / "data" / "outputs"

    channel_defs = [
        {
            "name": "System",
            "prefix": "System",
            "log_name": "System",
            "event_ids": [7045, 7040],
            "needs_admin": False,
            "description": "Service lifecycle events",
        },
        {
            "name": "Security",
            "prefix": "Security",
            "log_name": "Security",
            "event_ids": [4624, 4625, 4648, 4663, 4672, 4688, 6416],
            "needs_admin": True,
            "description": "Logon, process, device recognition, audited file access events",
        },
        {
            "name": "KernelPnP",
            "prefix": "KernelPnP",
            "log_name": "Microsoft-Windows-Kernel-PnP/Device Management",
            "event_ids": [],
            "needs_admin": False,
            "description": "USB device connect/disconnect",
        },
        {
            "name": "DeviceSetup",
            "prefix": "DeviceSetup",
            "log_name": "Microsoft-Windows-DeviceSetupManager/Admin",
            "event_ids": [],
            "needs_admin": False,
            "description": "Device container servicing",
        },
        {
            "name": "DriverFrameworks",
            "prefix": "DriverFrameworks",
            "log_name": "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
            "event_ids": [2003, 2010, 2100, 2101, 2105, 2106],
            "needs_admin": False,
            "description": "User-mode driver device arrival/completion",
        },
    ]

    channels = []
    for ch in channel_defs:
        cp_file = outputs_dir / f"{ch['prefix']}_checkpoint.txt"
        checkpoint_exists = cp_file.exists()
        heartbeat = _read_collector_heartbeat(outputs_dir, ch["prefix"], now)
        checkpoint_value = None
        last_modified = None
        age_minutes = None
        checkpoint_status = "no_checkpoint"

        if checkpoint_exists:
            try:
                checkpoint_value = int(cp_file.read_text().strip())
            except (ValueError, OSError):
                checkpoint_value = None
            try:
                mtime = datetime.fromtimestamp(cp_file.stat().st_mtime, tz=timezone.utc)
                last_modified = mtime.isoformat()
                age_minutes = round((now - mtime).total_seconds() / 60, 1)
                if age_minutes < 2:
                    checkpoint_status = "active"
                elif age_minutes < 60:
                    checkpoint_status = "idle"
                else:
                    checkpoint_status = "stale"
            except OSError:
                checkpoint_status = "error"

        collector_status = _collector_channel_status(
            heartbeat["status"],
            checkpoint_exists,
            age_minutes,
            ch["needs_admin"],
        )
        channels.append({
            "name": ch["name"],
            "prefix": ch["prefix"],
            "log_name": ch["log_name"],
            "event_ids": ch["event_ids"],
            "needs_admin": ch["needs_admin"],
            "description": ch["description"],
            "checkpoint_exists": checkpoint_exists,
            "checkpoint_value": checkpoint_value,
            "last_modified": last_modified,
            "age_minutes": age_minutes,
            "status": collector_status,
            "checkpoint_status": checkpoint_status,
            "heartbeat_at": heartbeat["last_seen"].isoformat() if heartbeat["last_seen"] else None,
            "heartbeat_age_seconds": heartbeat["age_seconds"],
        })

    active = [c for c in channels if c["checkpoint_exists"]]
    monitoring = [c for c in channels if c["status"] == "monitoring"]
    delayed = [c for c in channels if c["status"] == "delayed"]
    return {
        "checked_at": now.isoformat(),
        "total_channels": len(channel_defs),
        "active_channels": len(active),
        "monitoring_channels": len(monitoring),
        "delayed_channels": len(delayed),
        "channels": channels,
    }


@app.get("/api/analytics/agents", tags=["Agent Analytics"])
def get_agent_analytics():
    """Expose existing agent and supervisor output files."""

    output_dir = PROJECT_ROOT / "data" / "outputs"

    agent_files = {
        "Rule Agent": ["final_rule_agent_xgb_results.parquet"],
        "Login Agent": ["login_agent_results.parquet"],
        "File Agent": [
            "file_agent_v2_results.parquet",
            "file_agent_results.parquet",
        ],
        "Device Agent": [
            "device_agent_results.parquet",
            "device_agent_v2_results.parquet",
        ],
        "Network Agent": [
            "network_agent_v2_results.parquet",
            "network_agent_results.parquet",
        ],
        "Supervisor Agent": ["supervisor_agent_results.parquet"],
        "Risk Engine": ["risk_engine_results.parquet"],
    }

    results = {}

    for agent_name, candidates in agent_files.items():
        path = next(
            (output_dir / name for name in candidates
             if (output_dir / name).is_file()),
            None,
        )

        if path is None:
            results[agent_name] = {
                "available": False,
                "message": "Output file not found.",
            }
            continue

        try:
            df = _read_parquet_with_fallback(path)

            results[agent_name] = {
                "available": True,
                "mode": "historical",
                "file": path.name,
                "row_count": len(df),
                "columns": df.columns.tolist(),
                "sample_records": json.loads(
                    df.head(3).to_json(
                        orient="records",
                        date_format="iso",
                    )
                ),
            }
        except Exception as exc:
            results[agent_name] = {
                "available": False,
                "message": f"Could not read output: {type(exc).__name__}",
            }

    return {
        "source": "data/outputs",
        "results": results,
    }


@app.get("/api/analytics/models", tags=["Model Analytics"])
def get_model_analytics():
    """Return verified ML coverage, evaluation metrics, and score distributions."""
    metrics = {
        "dataset": {
            "total_user_days": 342706,
            "unique_users": 1000,
            "ground_truth_malicious_days": 32,
            "evaluation_timeframe": "2010-01-02 to 2011-05-17",
            "class_imbalance_ratio": "1 : 10,709",
        },
        "model_coverage": {
            "isolation_forest": {
                "heldout_test_rows": 66813,
                "training_rows": 275893,
                "split_type": "Chronological holdout (latest 20% of dates)",
                "contamination": 0.001,
                "score_representation": "Continuous anomaly intensity scaled [0, 100] from -score_samples(X)",
                "note": "Chronological holdout in 2011 contains only benign records as all CERT r4.1 malicious days occurred in mid-2010.",
            },
            "random_forest": {
                "heldout_test_rows": 68542,
                "split_type": "Stratified random holdout (20% of dataset)",
                "test_malicious_rows": 6,
                "score_representation": "Calibrated classifier probability scaled [0, 100]",
                "evaluation_metrics": {
                    "precision": 0.40,
                    "recall": 0.67,
                    "f1": 0.50,
                },
            },
            "lstm": {
                "heldout_test_rows": 62545,
                "split_type": "7-day sliding window sequences on stratified holdout",
                "test_malicious_rows": 6,
                "score_representation": "Sequence model prediction probability scaled [0, 100]",
                "evaluation_metrics": {
                    "precision": 0.38,
                    "recall": 0.50,
                    "f1": 0.43,
                },
            },
            "union_coverage_user_days": 161628,
            "three_model_intersection_user_days": 2646,
            "agent_only_fallback_user_days": 181078,
        },
        "supervisor_fusion": {
            "configured_agent_weights": {
                "Rule Agent (XGBoost)": 0.40,
                "Login Agent": 0.15,
                "File Agent": 0.15,
                "Device Agent": 0.15,
                "Network Agent": 0.15,
            },
            "configured_ml_weights": {
                "Isolation Forest": 0.40,
                "Random Forest": 0.30,
                "LSTM": 0.30,
            },
            "fusion_policy": "50% Agent Score + 50% Available ML Score (reweighted). 100% Agent Score when ML unavailable.",
            "detection_results": {
                "ground_truth_recall_at_medium": "100.0% (32 / 32 true malicious days flagged)",
                "high_threat_alerts": 10,
                "medium_threat_alerts": 5533,
                "low_routine_records": 337163,
            },
        },
    }
    return metrics


# Memoized user intelligence dataframe
_USER_INTEL_CACHE = None

@app.get("/api/users/intelligence", tags=["User Intelligence"])
def get_user_intelligence(
    limit: int = Query(default=50, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    """Return aggregated user intelligence ranked by risk."""
    global _USER_INTEL_CACHE

    if _USER_INTEL_CACHE is None:
        if not SUPERVISOR_FILE.exists():
            raise HTTPException(status_code=503, detail="Supervisor data unavailable.")

        df = _read_parquet_with_fallback(SUPERVISOR_FILE)
        grouped = df.groupby("user").agg(
            total_days=("day", "count"),
            max_risk=("supervisor_risk_score", "max"),
            avg_risk=("supervisor_risk_score", "mean"),
            high_risk_days=("supervisor_risk_score", lambda s: int((s >= 60.0).sum())),
            medium_risk_days=("supervisor_risk_score", lambda s: int(((s >= 25.0) & (s < 60.0)).sum())),
            is_malicious=("ground_truth", "max"),
        ).reset_index()

        grouped["max_threat_level"] = np.select(
            [grouped["max_risk"] >= 60.0, grouped["max_risk"] >= 25.0],
            ["HIGH", "MEDIUM"],
            default="LOW",
        )
        grouped = grouped.sort_values("max_risk", ascending=False).reset_index(drop=True)
        _USER_INTEL_CACHE = grouped

    if current_user["role"] == "employee":
        mapped_user = current_user.get("cert_user_id")
        if not mapped_user:
            page_source = _USER_INTEL_CACHE.iloc[0:0]
        else:
            page_source = _USER_INTEL_CACHE[
                _USER_INTEL_CACHE["user"].astype(str).str.upper()
                == str(mapped_user).strip().upper()
            ]
    else:
        page_source = _USER_INTEL_CACHE

    total_users = len(page_source)
    page_df = page_source.iloc[offset:offset + limit]

    return {
        "total_users": total_users,
        "limit": limit,
        "offset": offset,
        "users": [
            {
                "user": str(row["user"]),
                "total_days": int(row["total_days"]),
                "max_risk_score": round(float(row["max_risk"]), 2),
                "avg_risk_score": round(float(row["avg_risk"]), 2),
                "max_threat_level": str(row["max_threat_level"]),
                "high_risk_days": int(row["high_risk_days"]),
                "medium_risk_days": int(row["medium_risk_days"]),
                "is_malicious": bool(row["is_malicious"] == 1),
            }
            for _, row in page_df.iterrows()
        ],
    }


@app.get("/api/users/intelligence/{user_id}", tags=["User Intelligence"])
def get_user_detail(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Return individual user risk profile and incident timeline."""
    df = load_alerts()
    if current_user["role"] == "employee":
        mapped_user = current_user.get("cert_user_id")
        if not mapped_user:
            raise HTTPException(
                status_code=403,
                detail="No verified historical CERT identity is mapped to this account.",
            )
        if str(mapped_user).strip().upper() != user_id.strip().upper():
            raise HTTPException(
                status_code=403,
                detail="You can only access your own user intelligence.",
            )
    user_records = df[df["user"].astype(str).str.upper() == user_id.upper()]

    if user_records.empty:
        raise HTTPException(status_code=404, detail=f"User '{user_id}' not found.")

    elevated = user_records[user_records["risk_level"].isin(["HIGH", "MEDIUM"])].sort_values("day")

    return {
        "user": user_id.upper(),
        "total_days_recorded": len(user_records),
        "elevated_risk_days": len(elevated),
        "max_risk_score": round(float(user_records["supervisor_risk_score"].max()), 2),
        "avg_risk_score": round(float(user_records["supervisor_risk_score"].mean()), 2),
        "timeline": records_to_json(elevated.head(30)),
    }
