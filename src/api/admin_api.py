"""
Admin management API — employee accounts and incident management.
All endpoints require role='admin'. Audit log is written for every mutating action.
"""

import os
from pathlib import Path
from datetime import date
from typing import Optional

import bcrypt
import pandas as pd
import psycopg
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, HTTPException, Query, status
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from src.api.auth import get_current_user, require_role
from src.integration.agent_findings import (
    get_historical_agent_findings,
    get_historical_risk_profile,
)
from src.integration.live_agent_pipeline import run_live_agent_pipeline_for_user

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

DB_CONFIG = {
    "host": os.environ["DB_HOST"],
    "port": int(os.environ["DB_PORT"]),
    "dbname": os.environ["DB_NAME"],
    "user": os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
    "connect_timeout": 5,
}

router = APIRouter(prefix="/api/admin", tags=["Admin"])


def db():
    try:
        return psycopg.connect(**DB_CONFIG, row_factory=dict_row)
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Database unavailable.") from exc


def write_audit(conn, user_id: int, action: str, target_type: str, target_id: str, details: dict = None):
    conn.execute(
        "INSERT INTO audit_log (user_id, action, target_type, target_id, details) VALUES (%s,%s,%s,%s,%s)",
        (user_id, action, target_type, target_id, Jsonb(details or {})),
    )


# ── Dashboard stats ───────────────────────────────────────────────────────────

@router.get("/stats")
def admin_stats(current_user: dict = Depends(require_role("admin"))):
    """Summary counts for the admin overview dashboard."""
    with db() as conn:
        row = conn.execute("""
            SELECT
                (SELECT count(*) FROM app_users WHERE role='employee' AND account_type='live' AND is_active=TRUE) AS live_employees,
                (SELECT count(*) FROM app_users WHERE role='employee' AND account_type='cert' AND is_active=TRUE) AS cert_users,
                (SELECT count(*) FROM app_users WHERE is_active=TRUE) AS total_active_users,
                (SELECT count(*) FROM app_users WHERE role='employee' AND is_active=TRUE) AS monitored_users,
                (SELECT count(*) FROM security_events) AS total_live_events,
                (SELECT count(*) FROM security_alerts) AS total_alerts,
                (SELECT count(*) FROM security_alerts WHERE status='OPEN') AS open_alerts,
                (SELECT count(*) FROM security_alerts WHERE status='INVESTIGATING') AS investigating_alerts,
                (SELECT count(*) FROM security_alerts WHERE status IN ('RESOLVED','FALSE_POSITIVE')) AS resolved_alerts,
                (SELECT count(*) FROM security_alerts WHERE risk_level='HIGH') AS high_alerts,
                (SELECT count(*) FROM security_alerts WHERE risk_level='MEDIUM') AS medium_alerts,
                (SELECT count(*) FROM security_alerts WHERE risk_level='LOW') AS low_alerts,
                (SELECT count(DISTINCT alert_id) FROM incident_investigations) AS total_incidents,
                (SELECT count(*) FROM (
                    SELECT DISTINCT ON (alert_id) alert_id, new_status
                    FROM incident_investigations
                    ORDER BY alert_id, investigation_id DESC
                ) latest WHERE new_status='OPEN') AS open_incidents,
                (SELECT count(*) FROM (
                    SELECT DISTINCT ON (alert_id) alert_id, new_status
                    FROM incident_investigations
                    ORDER BY alert_id, investigation_id DESC
                ) latest WHERE new_status='INVESTIGATING') AS investigating_incidents,
                (SELECT count(*) FROM (
                    SELECT DISTINCT ON (alert_id) alert_id, new_status
                    FROM incident_investigations
                    ORDER BY alert_id, investigation_id DESC
                ) latest WHERE new_status IN ('RESOLVED','FALSE_POSITIVE')) AS resolved_incidents
        """).fetchone()
    result = dict(row)
    result.update({
        "high_risk": result["high_alerts"],
        "medium_risk": result["medium_alerts"],
        "low_risk": result["low_alerts"],
        "open_incidents": result["open_incidents"],
    })
    return result


# ── Employee listing ──────────────────────────────────────────────────────────

@router.get("/employees")
def list_employees(
    account_type: Optional[str] = None,
    search: Optional[str] = None,
    is_active: Optional[bool] = None,
    limit: int = 200,
    current_user: dict = Depends(require_role("admin")),
):
    """List all employee accounts with optional filters. Password hashes are never returned."""
    conditions = ["role = 'employee'"]
    params: list = []

    if account_type and account_type in ("live", "cert"):
        conditions.append("account_type = %s")
        params.append(account_type)
    if is_active is not None:
        conditions.append("is_active = %s")
        params.append(is_active)
    if search:
        conditions.append("(username ILIKE %s OR full_name ILIKE %s OR email ILIKE %s OR cert_user_id ILIKE %s OR employee_id ILIKE %s)")
        q = f"%{search}%"
        params.extend([q, q, q, q, q])

    params.append(min(limit, 500))
    where = " AND ".join(conditions)

    with db() as conn:
        rows = conn.execute(f"""
            SELECT
                u.user_id, u.username, u.email, u.full_name, u.role,
                u.account_type, u.employee_id, u.cert_user_id,
                u.monitored_username, u.department, u.job_role, u.supervisor,
                u.is_active, u.created_at, u.updated_at, u.last_login_at,
                (SELECT count(DISTINCT sa.alert_id)
                 FROM security_alerts sa
                 WHERE u.monitored_username IS NOT NULL
                   AND (
                       LOWER(sa.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))
                          = LOWER(u.monitored_username)
                   )
                ) AS alert_count,
                (SELECT count(DISTINCT sa.alert_id)
                 FROM security_alerts sa
                 JOIN incident_investigations ii ON ii.alert_id = sa.alert_id
                 WHERE u.monitored_username IS NOT NULL
                   AND (
                       LOWER(sa.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                ) AS incident_count,
                (SELECT count(*)
                 FROM security_alerts sa
                 WHERE u.monitored_username IS NOT NULL
                   AND sa.status='OPEN'
                   AND (
                       LOWER(sa.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                ) AS open_alert_count,
                (SELECT count(DISTINCT sa.alert_id)
                 FROM security_alerts sa
                 JOIN incident_investigations ii ON ii.alert_id = sa.alert_id
                 WHERE u.monitored_username IS NOT NULL
                   AND ii.new_status='OPEN'
                   AND (
                       LOWER(sa.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                ) AS open_incident_count,
                (SELECT max(e.event_timestamp)
                 FROM security_events e
                 WHERE u.monitored_username IS NOT NULL
                   AND (
                       LOWER(e.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(e.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                ) AS last_activity_at,
                (SELECT a.risk_score
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id=e.event_id
                 WHERE u.monitored_username IS NOT NULL
                   AND a.risk_score IS NOT NULL
                   AND (
                       LOWER(e.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(e.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                 ORDER BY e.event_timestamp DESC, e.event_id DESC LIMIT 1
                ) AS its_score,
                (SELECT a.risk_level
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id=e.event_id
                 WHERE u.monitored_username IS NOT NULL
                   AND a.risk_level IS NOT NULL
                   AND (
                       LOWER(e.user_name) = LOWER(u.monitored_username)
                       OR LOWER(SPLIT_PART(e.user_name, CHR(92), 2))
                           = LOWER(u.monitored_username)
                   )
                 ORDER BY e.event_timestamp DESC, e.event_id DESC LIMIT 1
                ) AS risk_level
            FROM app_users u
            WHERE {where}
            ORDER BY u.created_at DESC
            LIMIT %s
        """, params).fetchall()

    return {
        "count": len(rows),
        "employees": [
            {
                "user_id": r["user_id"],
                "username": r["username"],
                "email": r["email"],
                "full_name": r["full_name"],
                "account_type": r["account_type"],
                "employee_id": r["employee_id"],
                "cert_user_id": r["cert_user_id"],
                "monitored_username": r["monitored_username"],
                "department": r["department"],
                "job_role": r["job_role"],
                "supervisor": r["supervisor"],
                "is_active": r["is_active"],
                "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                "last_login_at": r["last_login_at"].isoformat() if r["last_login_at"] else None,
                "last_activity_at": r["last_activity_at"].isoformat() if r["last_activity_at"] else None,
                "its_score": round(float(r["its_score"]), 1) if r["its_score"] is not None else None,
                "risk_level": r["risk_level"],
                "alert_count": r["alert_count"],
                "open_alert_count": r["open_alert_count"],
                "open_incident_count": r["open_incident_count"],
                "incident_count": r["incident_count"],
            }
            for r in rows
        ],
    }


# ── Create employee ───────────────────────────────────────────────────────────

class CreateEmployeeRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(min_length=5, max_length=254)
    full_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=8, max_length=128)
    account_type: str = Field(pattern="^(live|cert)$")
    # live fields
    employee_id: Optional[str] = Field(default=None, max_length=100)
    monitored_username: Optional[str] = Field(default=None, max_length=200)
    # cert fields
    cert_user_id: Optional[str] = Field(default=None, max_length=50)
    # shared metadata
    department: Optional[str] = Field(default=None, max_length=200)
    job_role: Optional[str] = Field(default=None, max_length=200)
    supervisor: Optional[str] = Field(default=None, max_length=200)


@router.post("/employees", status_code=201)
def create_employee(
    body: CreateEmployeeRequest,
    current_user: dict = Depends(require_role("admin")),
):
    """Admin-only: create a live employee or CERT historical user account.
    Role is always 'employee'. Admins can only be created via create_admin.py script.
    """
    pw_hash = bcrypt.hashpw(body.password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    try:
        with db() as conn:
            row = conn.execute(
                """
                INSERT INTO app_users (
                    username, email, full_name, password_hash, role, account_type,
                    employee_id, monitored_username, cert_user_id,
                    department, job_role, supervisor
                ) VALUES (%s,%s,%s,%s,'employee',%s,%s,%s,%s,%s,%s,%s)
                RETURNING user_id, username, role, account_type
                """,
                (
                    body.username, body.email, body.full_name, pw_hash,
                    body.account_type, body.employee_id, body.monitored_username,
                    body.cert_user_id, body.department, body.job_role, body.supervisor,
                ),
            ).fetchone()
            write_audit(conn, current_user["user_id"], "CREATE_EMPLOYEE", "app_users",
                        str(row["user_id"]),
                        {"username": body.username, "account_type": body.account_type})
            conn.commit()

    except psycopg.errors.UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Username, email, employee_id, or cert_user_id already exists.",
        )

    return {
        "message": "Employee account created.",
        "user_id": row["user_id"],
        "username": row["username"],
        "account_type": row["account_type"],
    }


# ── Get single employee ───────────────────────────────────────────────────────

@router.get("/employees/{user_id}")
def get_employee(
    user_id: int,
    current_user: dict = Depends(require_role("admin")),
):
    with db() as conn:
        row = conn.execute(
            "SELECT user_id,username,email,full_name,role,account_type,employee_id,cert_user_id,"
            "monitored_username,department,job_role,supervisor,is_active,created_at,updated_at,last_login_at "
            "FROM app_users WHERE user_id=%s AND role='employee'",
            (user_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Employee not found.")
    r = dict(row)
    for f in ("created_at", "updated_at", "last_login_at"):
        r[f] = r[f].isoformat() if r[f] else None
    return r


def _employee_event_identifier(employee: dict) -> Optional[str]:
    return employee.get("monitored_username")


def _employee_name_filter(column: str) -> str:
    return (
        f"(LOWER({column}) = LOWER(%s) "
        f"OR LOWER(SPLIT_PART({column}, CHR(92), 2)) = LOWER(%s))"
    )


def _employee_name_params(identifier: str) -> tuple[str, str]:
    return identifier, identifier.rsplit("\\", 1)[-1]


SUPERVISOR_OUTPUT = PROJECT_ROOT / "data" / "outputs" / "supervisor_agent_results.parquet"


def _historical_supervisor_assessment(cert_user_id: str | None) -> dict:
    if not cert_user_id:
        return {
            "available": False,
            "status": "NO_MATCHING_USER",
            "reason": "No explicit CERT user mapping is configured.",
        }
    if not SUPERVISOR_OUTPUT.exists():
        return {
            "available": False,
            "status": "PROCESSING_ERROR",
            "reason": "The Supervisor Agent output file is unavailable.",
        }
    try:
        frame = pd.read_parquet(
            SUPERVISOR_OUTPUT,
            columns=[
                "user",
                "day",
                "existing_agent_score",
                "ml_model_score",
                "supervisor_risk_score",
                "supervisor_threat_level",
                "supervisor_prediction",
                "scoring_mode",
                "ml_models_available",
            ],
        )
        keys = frame["user"].astype("string").str.strip().str.upper()
        rows = frame.loc[keys.eq(cert_user_id.strip().upper())].copy()
        if rows.empty:
            return {
                "available": False,
                "status": "NO_MATCHING_USER",
                "reason": f"CERT user ID {cert_user_id!r} has no Supervisor Agent rows.",
            }
        rows["day"] = pd.to_datetime(rows["day"], errors="coerce")
        rows = rows.sort_values(["day"], ascending=False)
        latest = rows.iloc[0]
        return {
            "available": True,
            "status": str(latest["supervisor_threat_level"]),
            "source": "Historical CERT Supervisor Agent",
            "date": latest["day"].date().isoformat(),
            "score": float(latest["supervisor_risk_score"]),
            "existing_agent_score": (
                float(latest["existing_agent_score"])
                if pd.notna(latest["existing_agent_score"])
                else None
            ),
            "ml_model_score": (
                float(latest["ml_model_score"])
                if pd.notna(latest["ml_model_score"])
                else None
            ),
            "prediction": int(latest["supervisor_prediction"]),
            "scoring_mode": str(latest["scoring_mode"]),
            "ml_models_available": int(latest["ml_models_available"]),
            "record_count": len(rows),
        }
    except Exception as exc:
        return {
            "available": False,
            "status": "PROCESSING_ERROR",
            "reason": f"Supervisor Agent assessment could not be read: {type(exc).__name__}.",
        }


def _live_agent_source(
    name: str,
    observed_event_count: Optional[int],
    network_telemetry: Optional[dict] = None,
) -> dict:
    descriptions = {
        "login": "Live logon records are classified, but there is no dedicated Login Agent output or per-agent result store for Windows events.",
        "file": "Live file records are classified, but there is no dedicated File Agent output or per-agent result store for Windows events.",
        "device": "Live device records are classified, but there is no dedicated Device Agent output or per-agent result store for Windows events.",
        "network": "Network events may be classified, but live Network Agent scoring and a per-agent result store are not configured.",
    }
    findings = []
    reason = descriptions[name]
    if name == "network" and isinstance(network_telemetry, dict):
        findings = network_telemetry.get("attributed_samples") or []
        unattributed = network_telemetry.get("unattributed_system_count") or 0
        attributed_count = observed_event_count or 0
        if attributed_count > 0:
            reason = (
                f"{attributed_count} attributed live Windows Filtering Platform (5156/5157) "
                "event(s) captured with extracted network evidence. Live Network Agent risk "
                "score and priority are unavailable because live network scoring is not configured."
            )
        elif unattributed > 0:
            reason = (
                f"0 network events are attributed to this employee's Windows account. "
                f"PostgreSQL contains {unattributed:,} unattributed Windows Filtering Platform "
                "(5156/5157) telemetry records (user_name is NULL because WFP XML omits an "
                "interactive user). Live Network Agent scoring and priority are not configured."
            )

    return {
        "classification": "LIVE WINDOWS DATA",
        "status": "NOT IMPLEMENTED FOR LIVE DATA",
        "source": "PostgreSQL event classification; not a dedicated agent result",
        "finding_count": None,
        "observed_event_count": observed_event_count,
        "event_window_days": 30,
        "date_range": None,
        "findings": findings,
        "reason": reason,
    }


def _unmapped_live_source() -> dict:
    return {
        "classification": "LIVE WINDOWS DATA",
        "status": "NO MATCHING USER",
        "source": "PostgreSQL live Windows event records",
        "finding_count": None,
        "observed_event_count": None,
        "event_window_days": 30,
        "date_range": None,
        "findings": [],
        "reason": (
            "No monitored_username is explicitly linked to this employee; "
            "employee_id and CERT user IDs are not treated as Windows accounts."
        ),
    }


def _compose_employee_agents(
    historical: dict,
    monitoring_linked: bool,
    rule_source: Optional[dict] = None,
    observed_event_counts: Optional[dict] = None,
    network_telemetry: Optional[dict] = None,
    live_domain_sources: Optional[dict] = None,
) -> dict:
    observed_event_counts = observed_event_counts or {}
    live_domain_sources = live_domain_sources or {}
    agents = {}
    for name in ("rule", "login", "file", "device", "network"):
        if not monitoring_linked:
            live = _unmapped_live_source()
        elif name == "rule":
            live = rule_source or _unmapped_live_source()
        elif name in live_domain_sources:
            live = live_domain_sources[name]
        else:
            live = _live_agent_source(
                name,
                observed_event_counts.get(name),
                network_telemetry=network_telemetry if name == "network" else None,
            )
        history = historical[name]
        if live["status"] == "AVAILABLE":
            status = "AVAILABLE"
        elif history["status"] == "HISTORICAL ONLY":
            status = "HISTORICAL ONLY"
        elif "PROCESSING ERROR" in (live["status"], history["status"]):
            status = "PROCESSING ERROR"
        elif "NO RESULTS" in (live["status"], history["status"]):
            status = "NO RESULTS"
        elif live["status"] == "NO MATCHING USER":
            status = "NO MATCHING USER"
        elif live["status"] == "UNAVAILABLE FOR LIVE DATA":
            status = "UNAVAILABLE FOR LIVE DATA"
        else:
            status = "NOT IMPLEMENTED FOR LIVE DATA"
        agents[name] = {
            "status": status,
            "sources": [live, history],
        }
    return agents


@router.get("/employees/{user_id}/intelligence")
def admin_employee_intelligence(
    user_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_role("admin")),
):
    """Return one employee's live profile, trends, behaviour, anomalies and evidence timeline."""
    with db() as conn:
        employee = conn.execute(
            """
            SELECT user_id, username, email, full_name, account_type, employee_id,
                   cert_user_id, monitored_username, department, job_role,
                   supervisor, is_active, created_at, updated_at
            FROM app_users
            WHERE user_id = %s AND role = 'employee'
            """,
            (user_id,),
        ).fetchone()
        if not employee:
            raise HTTPException(status_code=404, detail="Employee not found.")

        profile = dict(employee)
        for field in ("created_at", "updated_at"):
            profile[field] = (
                profile[field].isoformat() if profile[field] else None
            )
        identifier = (
            _employee_event_identifier(profile)
            if profile["account_type"] == "live"
            else None
        )
        historical_agents = get_historical_agent_findings(
            profile.get("cert_user_id")
        )
        historical_risk = get_historical_risk_profile(
            profile.get("cert_user_id")
        )
        if profile["account_type"] == "cert":
            return {
                "available": False,
                "source": "CERT historical dataset",
                "timezone": "Asia/Kolkata",
                "profile": profile,
                "note": (
                    "This account is linked to historical CERT data, not live "
                    "Windows events. Live 30-day trends and incidents are unavailable."
                ),
                "agents": _compose_employee_agents(
                    historical_agents,
                    monitoring_linked=False,
                ),
                "historical_risk": historical_risk,
                "supervisor_assessment":
                    _historical_supervisor_assessment(profile.get("cert_user_id")),
            }
        if not identifier:
            return {
                "available": False,
                "source": "PostgreSQL live Windows events",
                "timezone": "Asia/Kolkata",
                "profile": profile,
                "note": (
                    "No monitored Windows username is linked to this employee. "
                    "Employee IDs are not used to infer Windows or CERT identities."
                ),
                "agents": _compose_employee_agents(
                    historical_agents,
                    monitoring_linked=False,
                ),
                "historical_risk": historical_risk,
                "supervisor_assessment":
                    _historical_supervisor_assessment(profile.get("cert_user_id")),
            }

        event_filter = _employee_name_filter("e.user_name")
        alert_filter = _employee_name_filter("sa.user_name")
        event_params = _employee_name_params(identifier)
        summary = conn.execute(
            f"""
            SELECT
                (SELECT count(*) FROM security_events e
                 WHERE {event_filter}) AS total_events,
                (SELECT max(e.event_timestamp) FROM security_events e
                 WHERE {event_filter}) AS last_activity_at,
                (SELECT count(*) FROM security_alerts sa
                 WHERE {alert_filter}) AS total_alerts,
                (SELECT count(*) FROM security_alerts sa
                 WHERE {alert_filter}
                   AND sa.status IN ('OPEN', 'INVESTIGATING')) AS active_threats,
                (SELECT min(sa.detected_at) FROM security_alerts sa
                 WHERE {alert_filter}) AS first_alert_at,
                (SELECT max(sa.detected_at) FROM security_alerts sa
                 WHERE {alert_filter}) AS last_alert_at,
                (SELECT a.risk_score
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id = e.event_id
                 WHERE {event_filter} AND a.risk_score IS NOT NULL
                 ORDER BY e.event_timestamp DESC, e.event_id DESC LIMIT 1) AS risk_score,
                (SELECT a.risk_level
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id = e.event_id
                 WHERE {event_filter} AND a.risk_score IS NOT NULL
                 ORDER BY e.event_timestamp DESC, e.event_id DESC LIMIT 1) AS risk_level,
                (SELECT avg(a.risk_score)
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id = e.event_id
                 WHERE {event_filter}
                   AND e.event_timestamp >= (
                       ((now() AT TIME ZONE 'Asia/Kolkata')::date - 29)
                       AT TIME ZONE 'Asia/Kolkata'
                   )
                   AND a.risk_score IS NOT NULL) AS mean_risk_score_30d
            """,
            event_params * 9,
        ).fetchone()

        trend_rows = conn.execute(
            f"""
            WITH days AS (
                SELECT generate_series(
                    (now() AT TIME ZONE 'Asia/Kolkata')::date - 29,
                    (now() AT TIME ZONE 'Asia/Kolkata')::date,
                    interval '1 day'
                )::date AS day
            ),
            daily_risk AS (
                SELECT (e.event_timestamp AT TIME ZONE 'Asia/Kolkata')::date AS day,
                       avg(a.risk_score) AS score
                FROM security_events e
                JOIN live_event_assessments a ON a.event_id = e.event_id
                WHERE {event_filter}
                  AND e.event_timestamp >= now() - interval '30 days'
                  AND a.risk_score IS NOT NULL
                GROUP BY 1
            ),
            daily_alerts AS (
                SELECT (sa.detected_at AT TIME ZONE 'Asia/Kolkata')::date AS day,
                       count(*) AS alert_count
                FROM security_alerts sa
                WHERE {alert_filter}
                  AND sa.detected_at >= now() - interval '30 days'
                GROUP BY 1
            )
            SELECT days.day, daily_risk.score,
                   COALESCE(daily_alerts.alert_count, 0) AS alert_count
            FROM days
            LEFT JOIN daily_risk USING (day)
            LEFT JOIN daily_alerts USING (day)
            ORDER BY days.day
            """,
            (*event_params, *event_params),
        ).fetchall()
        trend = [
            {
                "date": row["day"].isoformat(),
                "score": float(row["score"]) if row["score"] is not None else None,
                "alert_count": row["alert_count"],
            }
            for row in trend_rows
        ]

        behaviour_row = conn.execute(
            f"""
            SELECT
                count(*) AS total,
                count(*) FILTER (
                    WHERE e.event_code IN ('4624', '4625', '4648')
                ) AS login_events,
                count(*) FILTER (
                    WHERE e.event_code IN ('4624', '4625', '4648')
                      AND (
                        extract(hour FROM (e.event_timestamp AT TIME ZONE 'Asia/Kolkata')) < 9
                        OR extract(hour FROM (e.event_timestamp AT TIME ZONE 'Asia/Kolkata')) >= 18
                      )
                ) AS off_hours_logins,
                count(*) FILTER (
                    WHERE extract(hour FROM (e.event_timestamp AT TIME ZONE 'Asia/Kolkata'))
                      BETWEEN 9 AND 17
                ) AS work_hour_events,
                count(*) FILTER (
                    WHERE e.event_code IN ('4663', '4656')
                       OR p.event_category = 'FILE_ACTIVITY'
                ) AS file_events,
                count(*) FILTER (
                    WHERE e.event_code IN ('6416', '1010', '2003', '2010', '2100', '2101', '2105', '2106')
                       OR p.event_category = 'DEVICE_ACTIVITY'
                ) AS device_events,
                count(*) FILTER (
                    WHERE e.event_code IN ('5156', '5157')
                       OR p.event_category IN ('NETWORK_CONNECTION', 'NETWORK_BLOCKED')
                ) AS network_events,
                count(a.event_id) FILTER (
                    WHERE a.risk_score IS NOT NULL
                ) AS assessed_events,
                count(a.event_id) FILTER (
                    WHERE a.risk_level IN ('HIGH', 'MEDIUM')
                ) AS elevated_events,
                count(*) FILTER (
                    WHERE e.event_timestamp >= now() - interval '7 days'
                ) AS recent_7d,
                count(*) FILTER (
                    WHERE e.event_timestamp >= now() - interval '14 days'
                      AND e.event_timestamp < now() - interval '7 days'
                ) AS previous_7d
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = e.event_id
            WHERE {event_filter}
              AND e.event_timestamp >= now() - interval '30 days'
            """,
            event_params,
        ).fetchone()

        distribution_rows = conn.execute(
            f"""
            SELECT a.risk_level, count(*) AS count
            FROM security_events e
            JOIN live_event_assessments a ON a.event_id = e.event_id
            WHERE {event_filter} AND a.risk_level IN ('HIGH', 'MEDIUM', 'LOW')
            GROUP BY a.risk_level
            """,
            event_params,
        ).fetchall()
        risk_distribution = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for row in distribution_rows:
            risk_distribution[row["risk_level"]] = row["count"]

        hourly_rows = conn.execute(
            f"""
            WITH hours AS (SELECT generate_series(0, 23) AS hour)
            SELECT hours.hour, count(e.event_id) AS event_count
            FROM hours
            LEFT JOIN security_events e
              ON extract(hour FROM (e.event_timestamp AT TIME ZONE 'Asia/Kolkata')) = hours.hour
             AND e.event_timestamp >= (
                 ((now() AT TIME ZONE 'Asia/Kolkata')::date - 29)
                 AT TIME ZONE 'Asia/Kolkata'
             )
             AND {event_filter}
            GROUP BY hours.hour
            ORDER BY hours.hour
            """,
            event_params,
        ).fetchall()
        activity_by_hour_ist = [
            {"hour": int(row["hour"]), "count": int(row["event_count"])}
            for row in hourly_rows
        ]

        network_sample_rows = conn.execute(
            f"""
            SELECT e.event_id, e.event_timestamp, e.event_code, e.event_source,
                   e.details, p.event_category, p.signal_status,
                   p.evidence AS processing_evidence,
                   a.risk_score, a.risk_level, a.priority, a.assessment_status
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = e.event_id
            WHERE {event_filter}
              AND (
                  e.event_code IN ('5156', '5157')
                  OR p.event_category IN ('NETWORK_CONNECTION', 'NETWORK_BLOCKED')
              )
            ORDER BY e.event_timestamp DESC, e.event_id DESC
            LIMIT 10
            """,
            event_params,
        ).fetchall()
        unattributed_network_count = conn.execute(
            """
            SELECT count(*) AS n
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            WHERE e.user_name IS NULL
              AND (
                  e.event_code IN ('5156', '5157')
                  OR p.event_category IN ('NETWORK_CONNECTION', 'NETWORK_BLOCKED')
              )
            """
        ).fetchone()["n"]

        anomaly_rows = conn.execute(
            f"""
            SELECT sa.alert_id, sa.event_id, sa.detected_at, sa.risk_score,
                   sa.risk_level, sa.priority, sa.status, sa.explanation,
                   sa.agent_evidence, e.event_timestamp, e.event_source,
                   e.event_code, e.details, p.event_category
            FROM security_alerts sa
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_processing p ON p.event_id = sa.event_id
            WHERE {alert_filter}
              AND sa.risk_level IN ('HIGH', 'MEDIUM')
            ORDER BY sa.detected_at DESC, sa.alert_id DESC
            LIMIT 10
            """,
            _employee_name_params(identifier),
        ).fetchall()

        timeline_total = conn.execute(
            f"SELECT count(*) FROM security_events e WHERE {event_filter}",
            event_params,
        ).fetchone()["count"]
        timeline_rows = conn.execute(
            f"""
            SELECT e.event_id, e.event_timestamp, e.event_code, e.event_source,
                   e.event_type, e.details, p.event_category, p.signal_status,
                   p.evidence AS processing_evidence,
                   a.risk_score, a.risk_level, a.priority AS assessment_priority,
                   a.extracted_evidence,
                   sa.alert_id, sa.status AS alert_status, sa.priority AS alert_priority,
                   sa.explanation, sa.agent_evidence, ii.investigation_id, ii.new_status,
                   ii.resolution_decision, ii.resolved_at,
                   COALESCE(au.full_name, au.username) AS investigator
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = e.event_id
            LEFT JOIN LATERAL (
                SELECT alert_id, status, priority, explanation, agent_evidence
                FROM security_alerts
                WHERE event_id = e.event_id
                ORDER BY detected_at DESC, alert_id DESC
                LIMIT 1
            ) sa ON TRUE
            LEFT JOIN LATERAL (
                SELECT investigation_id, investigated_by, new_status,
                       resolution_decision, resolved_at
                FROM incident_investigations
                WHERE alert_id = sa.alert_id
                ORDER BY investigation_id DESC
                LIMIT 1
            ) ii ON TRUE
            LEFT JOIN app_users au ON au.user_id = ii.investigated_by
            WHERE {event_filter}
            ORDER BY e.event_timestamp DESC, e.event_id DESC
            LIMIT %s OFFSET %s
            """,
            (*event_params, limit, offset),
        ).fetchall()

        live_pipeline = run_live_agent_pipeline_for_user(conn, identifier, window_days=30)

    def percentage(part: int, total: int, calculation: str, minimum: int = 5):
        return {
            "value": round(part / total * 100, 1) if total >= minimum else None,
            "status": "available" if total >= minimum else "insufficient_data",
            "sample_size": total,
            "numerator": part,
            "denominator": total,
            "calculation": calculation,
        }

    behaviour = {
        "login_events_30_days": behaviour_row["login_events"],
        "off_hours_login_percentage": percentage(
            behaviour_row["off_hours_logins"],
            behaviour_row["login_events"],
            "Off-hours logons (Asia/Kolkata before 09:00 or at/after 18:00) / all logons × 100; requires at least 5 logons.",
        ),
        "work_hour_activity_percentage": percentage(
            behaviour_row["work_hour_events"],
            behaviour_row["total"],
            "Events from 09:00 through 17:59 Asia/Kolkata / all attributed events × 100; requires at least 5 events.",
        ),
        "file_events_30_days": behaviour_row["file_events"],
        "device_events_30_days": behaviour_row["device_events"],
        "network_events_30_days": behaviour_row["network_events"],
        "unusual_activity_percentage": percentage(
            behaviour_row["elevated_events"],
            behaviour_row["assessed_events"],
            "HIGH or MEDIUM assessments / assessments with a risk score × 100; requires at least 5 scored events.",
        ),
        "activity_change_vs_previous_7_days": (
            {
                "value": round(
                    (
                        behaviour_row["recent_7d"] - behaviour_row["previous_7d"]
                    ) / behaviour_row["previous_7d"] * 100,
                    1,
                ),
                "status": "available",
                "recent_7d": behaviour_row["recent_7d"],
                "previous_7d": behaviour_row["previous_7d"],
                "calculation": "(last 7 days − preceding 7 days) / preceding 7 days × 100.",
            }
            if behaviour_row["previous_7d"] > 0
            else {
                "value": None,
                "status": "insufficient_data",
                "recent_7d": behaviour_row["recent_7d"],
                "previous_7d": behaviour_row["previous_7d"],
                "calculation": "Requires at least one event in the preceding 7 days.",
            }
        ),
    }

    anomalies = []
    for row in anomaly_rows:
        evidence = row["agent_evidence"] if isinstance(row["agent_evidence"], dict) else {}
        details = row["details"] if isinstance(row["details"], dict) else {}
        anomalies.append({
            "alert_id": row["alert_id"],
            "event_id": row["event_id"],
            "timestamp": (
                row["event_timestamp"].isoformat()
                if row["event_timestamp"]
                else row["detected_at"].isoformat()
            ),
            "description": row["explanation"],
            "source": evidence.get("detection_source") or row["event_source"],
            "event_code": row["event_code"],
            "event_category": row["event_category"],
            "evidence": evidence.get("extracted_evidence") or details,
            "risk_score": float(row["risk_score"]),
            "risk_level": row["risk_level"],
            "priority": row["priority"],
            "status": row["status"],
        })

    timeline = []
    for row in timeline_rows:
        details = row["details"] if isinstance(row["details"], dict) else {}
        evidence = row["extracted_evidence"] if isinstance(row["extracted_evidence"], dict) else {}
        processing_evidence = (
            row["processing_evidence"]
            if isinstance(row["processing_evidence"], dict)
            else {}
        )
        network_evidence = (
            processing_evidence.get("network_evidence")
            if isinstance(processing_evidence.get("network_evidence"), dict)
            else {}
        )
        evidence = evidence or network_evidence or processing_evidence or details
        agent_evidence = row["agent_evidence"] if isinstance(row["agent_evidence"], dict) else {}
        timeline.append({
            "id": f"event-{row['event_id']}",
            "event_id": row["event_id"],
            "timestamp": row["event_timestamp"].isoformat() if row["event_timestamp"] else None,
            "kind": "security_event",
            "activity_type": row["event_category"] or row["event_type"],
            "signal_status": row["signal_status"],
            "description": (
                row["explanation"]
                or details.get("message")
                or row["event_type"]
                or "Windows event"
            ),
            "source": row["event_source"],
            "event_code": row["event_code"],
            "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "risk_level": row["risk_level"],
            "priority": row["assessment_priority"] or row["alert_priority"],
            "alert": (
                {
                    "alert_id": row["alert_id"],
                    "status": row["alert_status"],
                    "priority": row["alert_priority"],
                    "agent_evidence": agent_evidence,
                }
                if row["alert_id"]
                else None
            ),
            "incident": (
                {
                    "investigation_id": row["investigation_id"],
                    "status": row["new_status"],
                    "decision": row["resolution_decision"],
                    "updated_at": row["resolved_at"].isoformat() if row["resolved_at"] else None,
                    "investigator": row["investigator"],
                }
                if row["investigation_id"]
                else None
            ),
            "evidence": evidence or details,
        })

    attributed_network_samples = []
    for row in network_sample_rows:
        proc_ev = row["processing_evidence"] if isinstance(row["processing_evidence"], dict) else {}
        net_ev = proc_ev.get("network_evidence") if isinstance(proc_ev.get("network_evidence"), dict) else {}
        details = row["details"] if isinstance(row["details"], dict) else {}
        net_evidence = net_ev or {
            k: details[k]
            for k in (
                "application", "protocol", "direction", "source_address",
                "source_port", "destination_address", "destination_port",
                "connection_action",
            )
            if details.get(k) not in (None, "")
        }
        app_name = net_evidence.get("application") or "Application unavailable"
        dest = ":".join(
            str(x) for x in (net_evidence.get("destination_address"), net_evidence.get("destination_port")) if x
        )
        action = net_evidence.get("connection_action") or row["event_category"] or "NETWORK"
        attributed_network_samples.append({
            "timestamp": row["event_timestamp"].isoformat() if row["event_timestamp"] else None,
            "score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "risk_level": row["risk_level"],
            "priority": row["priority"],
            "status": row["assessment_status"] or "TELEMETRY_ONLY",
            "description": f"{action} · {app_name}" + (f" → {dest}" if dest else ""),
            "evidence": net_evidence,
        })

    network_telemetry = {
        "attributed_count_30d": int(behaviour_row["network_events"]),
        "unattributed_system_count": int(unattributed_network_count),
        "live_scoring_configured": False,
        "attributed_samples": attributed_network_samples,
        "explanation": (
            "Live Windows Filtering Platform events (5156/5157) capture network evidence "
            "(application, source/destination IP & port, protocol, action) in "
            "live_event_processing, but live Network Agent risk scoring is not configured "
            "and Windows WFP XML omits user identity unless explicitly attributed."
        ),
    }

    rule_source = {
        "classification": "LIVE WINDOWS DATA",
        "status": "AVAILABLE" if summary["total_alerts"] else "NO RESULTS",
        "source": (
            "Live Windows Rule-Based Risk Engine "
            "(PostgreSQL security_alerts and live_event_assessments)"
        ),
        "finding_count": summary["total_alerts"],
        "shown_findings": len(anomalies),
        "date_range": (
            {
                "start": summary["first_alert_at"].isoformat(),
                "end": summary["last_alert_at"].isoformat(),
            }
            if summary["first_alert_at"] and summary["last_alert_at"]
            else None
        ),
        "findings": anomalies,
        "reason": (
            None
            if summary["total_alerts"]
            else "The live rule engine has no persisted alerts for this employee."
        ),
    }
    agents = _compose_employee_agents(
        historical_agents,
        monitoring_linked=True,
        rule_source=rule_source,
        observed_event_counts={
            "login": behaviour_row["login_events"],
            "file": behaviour_row["file_events"],
            "device": behaviour_row["device_events"],
            "network": behaviour_row["network_events"],
        },
        network_telemetry=network_telemetry,
        live_domain_sources=live_pipeline.get("domain_sources"),
    )

    return {
        "available": True,
        "source": "PostgreSQL live Windows events and assessments",
        "timezone": "Asia/Kolkata",
        "profile": profile,
        "summary": {
            "current_risk_score": (
                float(summary["risk_score"]) if summary["risk_score"] is not None else None
            ),
            "current_risk_level": summary["risk_level"],
            "mean_risk_score_30d": (
                round(float(summary["mean_risk_score_30d"]), 1)
                if summary["mean_risk_score_30d"] is not None
                else None
            ),
            "total_alerts": summary["total_alerts"],
            "active_threats": summary["active_threats"],
            "total_incidents": summary["total_alerts"],
            "last_activity_at": (
                summary["last_activity_at"].isoformat()
                if summary["last_activity_at"]
                else None
            ),
        },
        "risk_distribution": risk_distribution,
        "risk_trend_30_days": trend,
        "activity_by_hour_ist": activity_by_hour_ist,
        "behavioural_patterns": behaviour,
        "network_telemetry": network_telemetry,
        "top_anomalies": anomalies,
        "agents": agents,
        "historical_risk": historical_risk,
        "live_supervisor_assessment": live_pipeline.get("live_supervisor_assessment"),
        "supervisor_assessment":
            _historical_supervisor_assessment(profile.get("cert_user_id")),
        "timeline": timeline,
        "timeline_count": timeline_total,
        "timeline_limit": limit,
        "timeline_offset": offset,
        "timeline_note": "One timeline entry per security event; related alerts and latest investigation are attached to that event.",
        "note": (
            None
            if summary["total_events"]
            else "No live Windows events are currently attributed to this employee."
        ),
    }


@router.get("/employees/{user_id}/threats")
def admin_employee_threats(
    user_id: int,
    severity: Optional[str] = None,
    alert_status: Optional[str] = None,
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    source: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_role("admin")),
):
    """Return paginated employee alerts with severity, status, date and source filters."""
    if severity and severity not in ("LOW", "MEDIUM", "HIGH"):
        raise HTTPException(status_code=422, detail="Invalid severity.")
    if alert_status and alert_status not in (
        "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE",
    ):
        raise HTTPException(status_code=422, detail="Invalid status.")
    if date_from and date_to and date_from > date_to:
        raise HTTPException(status_code=422, detail="date_from must not be after date_to.")

    with db() as conn:
        employee = conn.execute(
            "SELECT monitored_username, cert_user_id, employee_id "
            "FROM app_users WHERE user_id=%s AND role='employee'",
            (user_id,),
        ).fetchone()
        if not employee:
            raise HTTPException(status_code=404, detail="Employee not found.")
        identifier = _employee_event_identifier(dict(employee))
        if not identifier:
            return {"count": 0, "limit": limit, "offset": offset, "threats": []}

        conditions = [_employee_name_filter("sa.user_name")]
        name_params = list(_employee_name_params(identifier))
        params: list = list(name_params)
        if severity:
            conditions.append("COALESCE(a.risk_level, sa.risk_level) = %s")
            params.append(severity)
        if alert_status:
            conditions.append("sa.status = %s")
            params.append(alert_status)
        if date_from:
            conditions.append("sa.detected_at >= %s")
            params.append(date_from)
        if date_to:
            conditions.append("sa.detected_at < %s + interval '1 day'")
            params.append(date_to)
        if source:
            conditions.append(
                "COALESCE(sa.agent_evidence->>'detection_source', e.event_source, '') ILIKE %s"
            )
            params.append(f"%{source}%")
        where = " AND ".join(conditions)
        count = conn.execute(
            f"""
            SELECT count(*)
            FROM security_alerts sa
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = sa.event_id
            WHERE {where}
            """,
            params,
        ).fetchone()["count"]
        rows = conn.execute(
            f"""
            SELECT sa.alert_id, sa.event_id, sa.user_name, sa.detected_at,
                   COALESCE(a.risk_score, sa.risk_score) AS risk_score,
                   COALESCE(a.risk_level, sa.risk_level) AS risk_level,
                   COALESCE(a.priority, sa.priority) AS priority, sa.status,
                   COALESCE(a.scoring_reason, sa.explanation) AS description,
                   sa.agent_evidence, e.event_timestamp, e.event_source,
                   e.event_code, e.details, p.event_category
            FROM security_alerts sa
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = sa.event_id
            LEFT JOIN live_event_processing p ON p.event_id = sa.event_id
            WHERE {where}
            ORDER BY sa.detected_at DESC, sa.alert_id DESC
            LIMIT %s OFFSET %s
            """,
            (*params, limit, offset),
        ).fetchall()

    threats = []
    for row in rows:
        agent_evidence = row["agent_evidence"] if isinstance(row["agent_evidence"], dict) else {}
        threats.append({
            "alert_id": row["alert_id"],
            "event_id": row["event_id"],
            "title": row["event_category"] or row["event_code"] or "Security alert",
            "description": row["description"],
            "severity": row["risk_level"],
            "priority": row["priority"],
            "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "source_agent": agent_evidence.get("detection_source") or row["event_source"],
            "timestamp": (
                row["event_timestamp"].isoformat()
                if row["event_timestamp"]
                else row["detected_at"].isoformat()
            ),
            "status": row["status"],
            "evidence": agent_evidence.get("extracted_evidence") or row["details"] or {},
            "event_code": row["event_code"],
        })
    return {"count": count, "limit": limit, "offset": offset, "threats": threats}


@router.get("/employees/{user_id}/incidents")
def admin_employee_incidents(
    user_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(require_role("admin")),
):
    """Return employee alerts as incidents plus their latest investigator record."""
    with db() as conn:
        employee = conn.execute(
            "SELECT monitored_username, cert_user_id, employee_id "
            "FROM app_users WHERE user_id=%s AND role='employee'",
            (user_id,),
        ).fetchone()
        if not employee:
            raise HTTPException(status_code=404, detail="Employee not found.")
        identifier = _employee_event_identifier(dict(employee))
        if not identifier:
            return {"count": 0, "limit": limit, "offset": offset, "incidents": []}
        name_filter = _employee_name_filter("sa.user_name")
        name_params = _employee_name_params(identifier)
        count = conn.execute(
            f"SELECT count(*) FROM security_alerts sa WHERE {name_filter}",
            name_params,
        ).fetchone()["count"]
        rows = conn.execute(
            f"""
            SELECT sa.alert_id, sa.event_id, sa.detected_at, sa.status,
                   COALESCE(a.risk_level, sa.risk_level) AS severity,
                   COALESCE(a.priority, sa.priority) AS priority,
                   COALESCE(a.risk_score, sa.risk_score) AS risk_score,
                   COALESCE(a.scoring_reason, sa.explanation) AS description,
                   p.event_category, e.event_source,
                   ii.investigation_id, ii.new_status, ii.resolved_at,
                   COALESCE(u.full_name, u.username) AS investigator
            FROM security_alerts sa
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_processing p ON p.event_id = sa.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = sa.event_id
            LEFT JOIN LATERAL (
                SELECT investigation_id, investigated_by, new_status, resolved_at
                FROM incident_investigations
                WHERE alert_id = sa.alert_id
                ORDER BY investigation_id DESC
                LIMIT 1
            ) ii ON TRUE
            LEFT JOIN app_users u ON u.user_id = ii.investigated_by
            WHERE {name_filter}
            ORDER BY sa.detected_at DESC, sa.alert_id DESC
            LIMIT %s OFFSET %s
            """,
            (*name_params, limit, offset),
        ).fetchall()

    incidents = [
        {
            "incident_id": row["alert_id"],
            "alert_id": row["alert_id"],
            "event_id": row["event_id"],
            "title": row["event_category"] or "Security incident",
            "description": row["description"],
            "severity": row["severity"],
            "priority": row["priority"],
            "status": row["status"],
            "assigned_investigator": row["investigator"],
            "created_at": row["detected_at"].isoformat() if row["detected_at"] else None,
            "updated_at": row["resolved_at"].isoformat() if row["resolved_at"] else None,
            "investigation_id": row["investigation_id"],
            "investigation_status": row["new_status"],
            "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "source": row["event_source"],
        }
        for row in rows
    ]
    return {"count": count, "limit": limit, "offset": offset, "incidents": incidents}


# ── Update employee ───────────────────────────────────────────────────────────

class UpdateEmployeeRequest(BaseModel):
    is_active: Optional[bool] = None
    full_name: Optional[str] = Field(default=None, max_length=200)
    department: Optional[str] = Field(default=None, max_length=200)
    cert_user_id: Optional[str] = Field(default=None, max_length=50)
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)


@router.patch("/employees/{user_id}")
def update_employee(
    user_id: int,
    body: UpdateEmployeeRequest,
    current_user: dict = Depends(require_role("admin")),
):
    """Update employee metadata and explicit mappings, or reset password."""
    sets = ["updated_at = NOW()"]
    params: list = []
    changed: list = []

    if body.is_active is not None:
        sets.append("is_active = %s")
        params.append(body.is_active)
        changed.append("is_active")
    if body.full_name is not None:
        sets.append("full_name = %s")
        params.append(body.full_name)
        changed.append("full_name")
    if body.department is not None:
        sets.append("department = %s")
        params.append(body.department)
        changed.append("department")
    if "cert_user_id" in body.model_fields_set:
        cert_user_id = body.cert_user_id.strip() if body.cert_user_id else None
        sets.append("cert_user_id = %s")
        params.append(cert_user_id or None)
        changed.append("cert_user_id")
    if body.new_password is not None:
        pw_hash = bcrypt.hashpw(body.new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        sets.append("password_hash = %s")
        params.append(pw_hash)
        changed.append("password_reset")

    if len(sets) == 1:
        raise HTTPException(status_code=400, detail="No fields to update.")

    params.append(user_id)
    with db() as conn:
        affected = conn.execute(
            f"UPDATE app_users SET {', '.join(sets)} WHERE user_id=%s AND role='employee' RETURNING user_id",
            params,
        ).fetchone()
        if not affected:
            raise HTTPException(status_code=404, detail="Employee not found.")
        write_audit(conn, current_user["user_id"], "UPDATE_EMPLOYEE", "app_users",
                    str(user_id), {"fields_changed": changed})
        conn.commit()

    return {"message": "Employee updated.", "user_id": user_id, "fields_changed": changed}


# ── All incidents (admin view) ────────────────────────────────────────────────

@router.get("/incidents")
def admin_incidents(
    employee_id: Optional[str] = None,
    risk_level: Optional[str] = None,
    inc_status: Optional[str] = None,
    limit: int = 100,
    current_user: dict = Depends(require_role("admin")),
):
    """Return all incidents with optional filters. Includes internal_notes (admin only)."""
    conditions = ["1=1"]
    params: list = []

    if employee_id:
        conditions.append("sa.user_name = %s")
        params.append(employee_id)
    if risk_level and risk_level in ("LOW", "MEDIUM", "HIGH"):
        conditions.append("COALESCE(ass.risk_level, sa.risk_level) = %s")
        params.append(risk_level)
    if inc_status and inc_status in ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"):
        conditions.append("sa.status = %s")
        params.append(inc_status)

    params.append(min(limit, 500))
    where = " AND ".join(conditions)

    with db() as conn:
        rows = conn.execute(f"""
            SELECT sa.alert_id, sa.event_id, sa.user_name, sa.detected_at,
                   COALESCE(ass.risk_score, sa.risk_score) AS risk_score,
                   COALESCE(ass.risk_level, sa.risk_level) AS risk_level,
                   COALESCE(ass.priority, sa.priority) AS priority,
                   COALESCE(ass.scoring_reason, sa.explanation) AS explanation,
                   COALESCE(ass.recommended_action, sa.recommended_action) AS recommended_action,
                   sa.status, sa.agent_evidence, ass.scoring_breakdown AS current_scoring_breakdown,
                   ii.resolution_decision, ii.employee_visible_comment, ii.internal_notes,
                   ii.resolved_at, au.full_name AS resolved_by,
                   p.event_category, e.host_name, e.event_code, e.event_timestamp
            FROM security_alerts sa
            LEFT JOIN LATERAL (
                SELECT investigation_id, investigated_by, resolution_decision,
                       employee_visible_comment, internal_notes, resolved_at
                FROM incident_investigations
                WHERE alert_id = sa.alert_id
                ORDER BY investigation_id DESC
                LIMIT 1
            ) ii ON TRUE
            LEFT JOIN app_users au ON au.user_id = ii.investigated_by
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_processing p ON p.event_id = sa.event_id
            LEFT JOIN live_event_assessments ass ON ass.event_id = sa.event_id
            WHERE {where}
            ORDER BY sa.detected_at DESC
            LIMIT %s
        """, params).fetchall()

    def fmt(r):
        ae = r["agent_evidence"] or {}
        return {
            "alert_id": r["alert_id"],
            "user_name": r["user_name"],
            "detected_at": r["detected_at"].isoformat() if r["detected_at"] else None,
            "risk_score": round(float(r["risk_score"]), 1) if r["risk_score"] is not None else None,
            "risk_level": r["risk_level"],
            "priority": r["priority"],
            "incident_type": r["event_category"] or "Security Event",
            "explanation": r["explanation"],
            "recommended_action": r["recommended_action"],
            "status": r["status"],
            "host_name": r["host_name"],
            "event_code": r["event_code"],
            "event_timestamp": r["event_timestamp"].isoformat() if r["event_timestamp"] else None,
            "scoring_breakdown": (
                r["current_scoring_breakdown"]
                or (ae.get("scoring_breakdown") if ae else None)
            ),
            "resolution": {
                "decision": r["resolution_decision"],
                "employee_comment": r["employee_visible_comment"],
                "internal_notes": r["internal_notes"],
                "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
                "resolved_by": r["resolved_by"],
            } if any((
                r["resolution_decision"],
                r["employee_visible_comment"],
                r["internal_notes"],
                r["resolved_at"],
            )) else None,
        }

    return {"count": len(rows), "incidents": [fmt(r) for r in rows]}


# ── Investigate / resolve incident ───────────────────────────────────────────

class InvestigateRequest(BaseModel):
    new_status: str = Field(pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$")
    resolution_decision: Optional[str] = None
    employee_visible_comment: Optional[str] = None
    internal_notes: Optional[str] = None


@router.post("/incidents/{alert_id}/investigate")
def investigate_incident(
    alert_id: int,
    body: InvestigateRequest,
    current_user: dict = Depends(require_role("admin")),
):
    """Update incident status and save investigation record.
    Original risk_score, risk_level, and agent_evidence are NEVER modified.
    Every action is recorded in audit_log.
    """
    with db() as conn:
        alert = conn.execute(
            "SELECT alert_id, status FROM security_alerts WHERE alert_id=%s", (alert_id,)
        ).fetchone()
        if not alert:
            raise HTTPException(status_code=404, detail="Incident not found.")

        prev_status = alert["status"]

        inv = conn.execute(
            """
            INSERT INTO incident_investigations
                (alert_id, investigated_by, previous_status, new_status,
                 resolution_decision, employee_visible_comment, internal_notes)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            RETURNING investigation_id
            """,
            (alert_id, current_user["user_id"], prev_status, body.new_status,
             body.resolution_decision, body.employee_visible_comment, body.internal_notes),
        ).fetchone()

        conn.execute(
            "UPDATE security_alerts SET status=%s, investigation_id=%s WHERE alert_id=%s",
            (body.new_status, inv["investigation_id"], alert_id),
        )

        write_audit(conn, current_user["user_id"], "INVESTIGATE_INCIDENT", "security_alerts",
                    str(alert_id), {
                        "prev_status": prev_status,
                        "new_status": body.new_status,
                        "decision": body.resolution_decision,
                        "has_employee_comment": bool(body.employee_visible_comment),
                        "has_internal_notes": bool(body.internal_notes),
                    })
        conn.commit()

    return {
        "message": "Investigation saved.",
        "alert_id": alert_id,
        "investigation_id": inv["investigation_id"],
        "new_status": body.new_status,
    }


# ── Incident history ──────────────────────────────────────────────────────────

@router.get("/incidents/{alert_id}/history")
def incident_history(
    alert_id: int,
    current_user: dict = Depends(require_role("admin")),
):
    """Full investigation history for an incident."""
    with db() as conn:
        rows = conn.execute("""
            SELECT ii.investigation_id, ii.previous_status, ii.new_status,
                   ii.resolution_decision, ii.employee_visible_comment, ii.internal_notes,
                   ii.resolved_at, au.full_name, au.username
            FROM incident_investigations ii
            JOIN app_users au ON au.user_id = ii.investigated_by
            WHERE ii.alert_id=%s ORDER BY ii.resolved_at DESC
        """, (alert_id,)).fetchall()

    return {
        "alert_id": alert_id,
        "count": len(rows),
        "history": [
            {
                "investigation_id": r["investigation_id"],
                "previous_status": r["previous_status"],
                "new_status": r["new_status"],
                "resolution_decision": r["resolution_decision"],
                "employee_visible_comment": r["employee_visible_comment"],
                "internal_notes": r["internal_notes"],
                "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
                "investigated_by": r["full_name"] or r["username"],
            }
            for r in rows
        ],
    }


# ── Audit log ─────────────────────────────────────────────────────────────────

@router.get("/audit-log")
def get_audit_log(
    limit: int = 100,
    current_user: dict = Depends(require_role("admin")),
):
    """Return recent admin audit log entries."""
    with db() as conn:
        rows = conn.execute("""
            SELECT al.audit_id, al.action, al.target_type, al.target_id,
                   al.details, al.created_at, au.username AS admin_username
            FROM audit_log al
            LEFT JOIN app_users au ON au.user_id = al.user_id
            ORDER BY al.created_at DESC
            LIMIT %s
        """, (min(limit, 1000),)).fetchall()

    return {
        "count": len(rows),
        "entries": [
            {
                "audit_id": r["audit_id"],
                "action": r["action"],
                "target_type": r["target_type"],
                "target_id": r["target_id"],
                "details": r["details"],
                "created_at": r["created_at"].isoformat() if r["created_at"] else None,
                "admin": r["admin_username"],
            }
            for r in rows
        ],
    }
