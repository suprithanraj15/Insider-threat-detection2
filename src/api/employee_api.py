"""
Employee self-service API.
All endpoints derive identity from JWT — never from query parameters.
internal_notes are NEVER returned to employees.
"""

import os
from pathlib import Path
from typing import Optional
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pandas as pd
import psycopg
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row

from src.api.auth import get_current_user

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

router = APIRouter(prefix="/api/employee", tags=["Employee"])
IST_TIMEZONE = ZoneInfo("Asia/Kolkata")


def timestamp_in_ist(timestamp: datetime) -> datetime:
    """Convert a timezone-aware UTC timestamp to Asia/Kolkata."""
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(IST_TIMEZONE)


def is_ist_work_hour(timestamp: datetime) -> bool:
    return 9 <= timestamp_in_ist(timestamp).hour < 18


def calculate_off_hours_login_share(off_hours_logins: int, valid_logons: int) -> dict:
    if valid_logons == 0:
        return {
            "value": None,
            "status": "insufficient_data",
            "sample_size": 0,
            "numerator": off_hours_logins,
            "denominator": 0,
            "calculation":
                "Off-hours logons (Asia/Kolkata before 09:00 or at/after 18:00) / valid logons × 100.",
        }
    return {
        "value": round(off_hours_logins / valid_logons * 100, 1),
        "status": "low_sample" if valid_logons < 5 else "available",
        "sample_size": valid_logons,
        "numerator": off_hours_logins,
        "denominator": valid_logons,
        "calculation":
            "Off-hours logons (Asia/Kolkata before 09:00 or at/after 18:00) / valid logons × 100.",
    }

PARQUET_FILES = {
    "rule": PROJECT_ROOT / "data" / "outputs" / "final_rule_agent_xgb_results.parquet",
    "login": PROJECT_ROOT / "data" / "outputs" / "login_agent_results.parquet",
    "file": PROJECT_ROOT / "data" / "outputs" / "file_agent_v2_results.parquet",
    "device": PROJECT_ROOT / "data" / "outputs" / "device_agent_results.parquet",
    "network": PROJECT_ROOT / "data" / "outputs" / "network_agent_v2_results.parquet",
}


def db():
    try:
        return psycopg.connect(**DB_CONFIG, row_factory=dict_row)
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Database unavailable.") from exc


def get_employee_identifier(user: dict) -> Optional[str]:
    """Return the identifier used to look up events/alerts for this employee.
    For live employees: monitored_username or employee_id.
    For CERT employees: cert_user_id.
    """
    if user.get("account_type") == "cert":
        return user.get("cert_user_id")
    return user.get("monitored_username") or user.get("employee_id")


def _employee_username_filter(column: str) -> str:
    """Match the configured username and Windows' optional machine/domain prefix."""
    return (
        f"(LOWER({column}) = LOWER(%s) "
        f"OR LOWER(SPLIT_PART({column}, CHR(92), 2)) = LOWER(%s))"
    )


def _employee_username_params(identifier: str) -> tuple[str, str]:
    return identifier, identifier.rsplit("\\", 1)[-1]


# ── Profile ───────────────────────────────────────────────────────────────────

@router.get("/profile")
def get_profile(current_user: dict = Depends(get_current_user)):
    """Return the authenticated employee's own profile. Never exposes password_hash."""
    return {
        "user_id": current_user["user_id"],
        "username": current_user["username"],
        "email": current_user.get("email"),
        "full_name": current_user.get("full_name"),
        "role": current_user["role"],
        "account_type": current_user.get("account_type", "live"),
        "employee_id": current_user.get("employee_id"),
        "cert_user_id": current_user.get("cert_user_id"),
        "monitored_username": current_user.get("monitored_username"),
        "department": current_user.get("department"),
        "job_role": current_user.get("job_role"),
    }


# ── Stats ─────────────────────────────────────────────────────────────────────

@router.get("/stats")
def employee_stats(current_user: dict = Depends(get_current_user)):
    """Dashboard summary counts for the authenticated employee."""
    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "total": 0,
            "open": 0,
            "investigating": 0,
            "resolved": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total_alerts": 0,
            "open_alerts": 0,
            "investigating_alerts": 0,
            "resolved_alerts": 0,
            "total_incidents": 0,
            "open_incidents": 0,
            "investigating_incidents": 0,
            "resolved_incidents": 0,
            "active_threats": 0,
            "active_threat_definition":
                "Alerts whose status is OPEN or INVESTIGATING.",
        }

    with db() as conn:
        alert_row = conn.execute(f"""
            SELECT
                count(*) AS total,
                count(*) FILTER (WHERE status='OPEN') AS open,
                count(*) FILTER (WHERE status='INVESTIGATING') AS investigating,
                count(*) FILTER (WHERE status IN ('RESOLVED','FALSE_POSITIVE')) AS resolved,
                count(*) FILTER (WHERE risk_level='HIGH') AS high,
                count(*) FILTER (WHERE risk_level='MEDIUM') AS medium,
                count(*) FILTER (WHERE risk_level='LOW') AS low
            FROM security_alerts
            WHERE {_employee_username_filter("user_name")}
        """, _employee_username_params(identifier)).fetchone()
        incident_row = conn.execute(f"""
            WITH latest AS (
                SELECT DISTINCT ON (ii.alert_id)
                    ii.alert_id,
                    ii.new_status
                FROM incident_investigations ii
                JOIN security_alerts sa ON sa.alert_id = ii.alert_id
                WHERE {_employee_username_filter("sa.user_name")}
                ORDER BY ii.alert_id, ii.investigation_id DESC
            )
            SELECT
                count(*) AS total,
                count(*) FILTER (WHERE new_status='OPEN') AS open,
                count(*) FILTER (WHERE new_status='INVESTIGATING') AS investigating,
                count(*) FILTER (WHERE new_status IN ('RESOLVED','FALSE_POSITIVE')) AS resolved
            FROM latest
        """, _employee_username_params(identifier)).fetchone()

    alerts = dict(alert_row)
    incidents = dict(incident_row)
    return {
        # Compatibility keys remain alert-oriented.
        "total": alerts["total"],
        "open": alerts["open"],
        "investigating": alerts["investigating"],
        "resolved": alerts["resolved"],
        "high": alerts["high"],
        "medium": alerts["medium"],
        "low": alerts["low"],
        "total_alerts": alerts["total"],
        "open_alerts": alerts["open"],
        "investigating_alerts": alerts["investigating"],
        "resolved_alerts": alerts["resolved"],
        "total_incidents": incidents["total"],
        "open_incidents": incidents["open"],
        "investigating_incidents": incidents["investigating"],
        "resolved_incidents": incidents["resolved"],
        "active_threats":
            alerts["open"] + alerts["investigating"],
        "active_threat_definition":
            "Alerts whose status is OPEN or INVESTIGATING.",
    }


@router.get("/dashboard")
def employee_dashboard(current_user: dict = Depends(get_current_user)):
    """Return live dashboard metrics scoped to the authenticated employee."""
    profile = {
        "user_id": current_user["user_id"],
        "username": current_user["username"],
        "full_name": current_user.get("full_name"),
        "account_type": current_user.get("account_type", "live"),
        "employee_id": current_user.get("employee_id"),
        "department": current_user.get("department"),
        "job_role": current_user.get("job_role"),
    }
    if current_user.get("account_type") == "cert":
        return {
            "available": False,
            "source": "CERT historical dataset",
            "timezone": "Asia/Kolkata",
            "profile": profile,
            "note": "Live Windows dashboard data is not available for CERT accounts.",
        }

    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "available": False,
            "source": "PostgreSQL live Windows events",
            "timezone": "Asia/Kolkata",
            "profile": profile,
            "note": "No monitored Windows username is linked to this account.",
        }

    event_filter = _employee_username_filter("e.user_name")
    alert_filter = _employee_username_filter("sa.user_name")
    event_params = _employee_username_params(identifier)
    with db() as conn:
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
                (SELECT a.risk_score
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id = e.event_id
                 WHERE {event_filter} AND a.risk_score IS NOT NULL
                 ORDER BY e.event_timestamp DESC, e.event_id DESC
                 LIMIT 1) AS current_risk_score,
                (SELECT a.risk_level
                 FROM security_events e
                 JOIN live_event_assessments a ON a.event_id = e.event_id
                 WHERE {event_filter} AND a.risk_score IS NOT NULL
                 ORDER BY e.event_timestamp DESC, e.event_id DESC
                 LIMIT 1) AS current_risk_level,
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
            (
                *event_params,
                *event_params,
                *event_params,
                *event_params,
                *event_params,
                *event_params,
                *event_params,
            ),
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

        trend_rows = conn.execute(
            f"""
            WITH days AS (
                SELECT generate_series(
                    (now() AT TIME ZONE 'Asia/Kolkata')::date - 6,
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
                  AND e.event_timestamp >= (
                     ((now() AT TIME ZONE 'Asia/Kolkata')::date - 6)
                     AT TIME ZONE 'Asia/Kolkata'
                  )
                  AND a.risk_score IS NOT NULL
                GROUP BY 1
            ),
            daily_alerts AS (
                SELECT (sa.detected_at AT TIME ZONE 'Asia/Kolkata')::date AS day,
                       count(*) AS alert_count
                FROM security_alerts sa
                WHERE {alert_filter}
                  AND sa.detected_at >= (
                     ((now() AT TIME ZONE 'Asia/Kolkata')::date - 6)
                     AT TIME ZONE 'Asia/Kolkata'
                  )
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
        alert_count_7_days = sum(row["alert_count"] for row in trend)

        daily_rows = conn.execute(
            f"""
            WITH days AS (
                SELECT generate_series(
                    (now() AT TIME ZONE 'Asia/Kolkata')::date - 6,
                    (now() AT TIME ZONE 'Asia/Kolkata')::date,
                    interval '1 day'
                )::date AS day
            )
            SELECT days.day, count(e.event_id) AS event_count
            FROM days
            LEFT JOIN security_events e
              ON (e.event_timestamp AT TIME ZONE 'Asia/Kolkata')::date = days.day
             AND {event_filter}
            GROUP BY days.day
            ORDER BY days.day
            """,
            event_params,
        ).fetchall()
        daily_activity = [
            {"date": row["day"].isoformat(), "count": row["event_count"]}
            for row in daily_rows
        ]

        category_rows = conn.execute(
            f"""
            SELECT
                CASE
                    WHEN e.event_code IN ('4624', '4625', '4648') THEN 'LOGIN'
                    WHEN e.event_code IN ('4663', '4656')
                      OR p.event_category = 'FILE_ACTIVITY' THEN 'FILE'
                    WHEN e.event_code IN ('6416', '1010', '2003', '2010', '2100', '2101', '2105', '2106')
                      OR p.event_category = 'DEVICE_ACTIVITY' THEN 'DEVICE'
                    WHEN e.event_code IN ('5156', '5157')
                      OR p.event_category IN ('NETWORK_CONNECTION', 'NETWORK_BLOCKED') THEN 'NETWORK'
                    ELSE 'OTHER'
                END AS category,
                count(*) AS event_count
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            WHERE {event_filter}
              AND e.event_timestamp >= (
                  ((now() AT TIME ZONE 'Asia/Kolkata')::date - 29)
                  AT TIME ZONE 'Asia/Kolkata'
              )
            GROUP BY 1
            ORDER BY 1
            """,
            event_params,
        ).fetchall()
        activity_categories = [
            {"category": row["category"], "count": row["event_count"]}
            for row in category_rows
        ]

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
        activity_by_hour = [
            {"hour": row["hour"], "count": row["event_count"]}
            for row in hourly_rows
        ]

        behaviour = conn.execute(
            f"""
            SELECT
                count(*) FILTER (WHERE a.risk_level IN ('HIGH', 'MEDIUM')) AS suspicious,
                count(*) FILTER (WHERE a.risk_level = 'LOW') AS normal,
                count(*) FILTER (WHERE a.risk_score IS NULL OR a.risk_level IS NULL) AS unscored,
                count(*) AS total_30d,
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
                count(*) FILTER (
                    WHERE e.event_timestamp >= (
                        ((now() AT TIME ZONE 'Asia/Kolkata')::date - 6)
                        AT TIME ZONE 'Asia/Kolkata'
                    )
                ) AS recent_7d,
                count(*) FILTER (
                    WHERE e.event_timestamp >= (
                        ((now() AT TIME ZONE 'Asia/Kolkata')::date - 13)
                        AT TIME ZONE 'Asia/Kolkata'
                    )
                      AND e.event_timestamp < (
                        ((now() AT TIME ZONE 'Asia/Kolkata')::date - 6)
                        AT TIME ZONE 'Asia/Kolkata'
                    )
                ) AS previous_7d
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = e.event_id
            WHERE {event_filter}
              AND e.event_timestamp >= (
                  ((now() AT TIME ZONE 'Asia/Kolkata')::date - 29)
                  AT TIME ZONE 'Asia/Kolkata'
              )
            """,
            event_params,
        ).fetchone()

        recent_rows = conn.execute(
            f"""
            SELECT e.event_id, e.event_timestamp, e.event_code, e.event_source,
                   e.event_type, e.details, p.event_category, p.signal_status,
                   p.processed_at, a.risk_score, a.risk_level, sa.status AS alert_status
            FROM security_events e
            LEFT JOIN live_event_processing p ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments a ON a.event_id = e.event_id
            LEFT JOIN LATERAL (
                SELECT status FROM security_alerts
                WHERE event_id = e.event_id
                ORDER BY detected_at DESC, alert_id DESC
                LIMIT 1
            ) sa ON TRUE
            WHERE {event_filter}
            ORDER BY e.event_timestamp DESC, e.event_id DESC
            LIMIT 50
            """,
            event_params,
        ).fetchall()

    recent_events = []
    for row in recent_rows:
        details = row["details"] if isinstance(row["details"], dict) else {}
        recent_events.append({
            "event_id": row["event_id"],
            "timestamp": row["event_timestamp"].isoformat() if row["event_timestamp"] else None,
            "activity_type": row["event_category"] or row["event_type"],
            "description": str(
                details.get("message")
                or details.get("description")
                or row["event_type"]
                or "Windows event"
            )[:500],
            "source": row["event_source"],
            "event_code": row["event_code"],
            "risk_score": float(row["risk_score"]) if row["risk_score"] is not None else None,
            "risk_level": row["risk_level"],
            "status": (
                row["alert_status"]
                or ("PENDING" if row["processed_at"] is None else row["signal_status"] or "PROCESSED")
            ),
        })

    def behavioural_percentage(part: int, total: int, calculation: str):
        if total == 0:
            return {
                "value": None,
                "status": "insufficient_data",
                "sample_size": total,
                "calculation": calculation,
            }
        return {
            "value": round(part / total * 100, 1),
            "status": "low_sample" if total < 5 else "available",
            "sample_size": total,
            "numerator": part,
            "denominator": total,
            "calculation": calculation,
        }

    behavioural_indicators = {
        "off_hours_login_percentage": calculate_off_hours_login_share(
            behaviour["off_hours_logins"],
            behaviour["login_events"],
        ),
        "work_hour_event_share": behavioural_percentage(
            behaviour["work_hour_events"],
            behaviour["total_30d"],
            "Events from 09:00 through 17:59 Asia/Kolkata / all attributed events × 100.",
        ),
        "login_frequency_30d": behaviour["login_events"],
        "file_frequency_30d": behaviour["file_events"],
        "device_frequency_30d": behaviour["device_events"],
        "network_frequency_30d": behaviour["network_events"],
        "activity_change_vs_previous_7_days": (
            {
                "value": round(
                    (behaviour["recent_7d"] - behaviour["previous_7d"])
                    / behaviour["previous_7d"] * 100,
                    1,
                ),
                "status": "available",
                "recent_7d": behaviour["recent_7d"],
                "previous_7d": behaviour["previous_7d"],
                "calculation": "(last 7 days − preceding 7 days) / preceding 7 days × 100.",
            }
            if behaviour["previous_7d"] > 0
            else {
                "value": None,
                "status": "insufficient_data",
                "recent_7d": behaviour["recent_7d"],
                "previous_7d": behaviour["previous_7d"],
                "calculation": "Requires at least one event in the preceding 7 days.",
            }
        ),
    }

    return {
        "available": True,
        "source": "PostgreSQL live Windows events",
        "timezone": "Asia/Kolkata",
        "profile": profile,
        "summary": {
            "current_risk_score": (
                float(summary["current_risk_score"])
                if summary["current_risk_score"] is not None
                else None
            ),
            "current_risk_level": summary["current_risk_level"],
            "total_alerts": summary["total_alerts"],
            "active_threats": summary["active_threats"],
            "active_threat_definition":
                "Alerts whose status is OPEN or INVESTIGATING.",
            "mean_risk_score_30d": (
                round(float(summary["mean_risk_score_30d"]), 1)
                if summary["mean_risk_score_30d"] is not None
                else None
            ),
            "total_events": summary["total_events"],
            "last_activity_at": (
                summary["last_activity_at"].isoformat()
                if summary["last_activity_at"]
                else None
            ),
        },
        "risk_distribution": risk_distribution,
        "trend_7_days": trend,
        "alert_count_7_days": alert_count_7_days,
        "recent_alert_limit": 50,
        "activity": {
            "window_days": 30,
            "daily_volume_7_days": daily_activity,
            "by_hour_ist_30_days": activity_by_hour,
            "categories_30_days": activity_categories,
            "suspicious_vs_normal_30_days": {
                "suspicious": behaviour["suspicious"],
                "normal": behaviour["normal"],
                "unscored": behaviour["unscored"],
                "calculation": "Suspicious=HIGH or MEDIUM assessment; normal=LOW; unscored has no risk level.",
            },
            "behavioural_indicators": behavioural_indicators,
        },
        "recent_events": recent_events,
        "note": (
            None
            if summary["total_events"]
            else "No live Windows events are currently attributed to this account."
        ),
    }


# ── Live file activity ────────────────────────────────────────────────────────

@router.get("/file-events")
def employee_file_events(
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Return file events attributed to the authenticated employee's Windows account."""
    if current_user.get("account_type") == "cert":
        return {
            "count": 0,
            "events": [],
            "note": "CERT file history is available in Historical Analysis, not live monitoring.",
        }

    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "count": 0,
            "events": [],
            "note": "No monitored Windows username is linked to this account.",
        }

    with db() as conn:
        rows = conn.execute(
            f"""
            SELECT e.event_id, e.event_timestamp, e.host_name, e.user_name,
                   e.event_code, e.details, p.processed_at, p.event_category,
                   ass.risk_score, ass.risk_level, ass.extracted_evidence
            FROM security_events AS e
            LEFT JOIN live_event_processing AS p
                ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments AS ass
                ON ass.event_id = e.event_id
            WHERE (
                    p.event_category = 'FILE_ACTIVITY'
                    OR (
                        e.event_code IN ('4663', '4656')
                        AND e.event_source = 'Microsoft-Windows-Security-Auditing'
                    )
                )
              AND {_employee_username_filter("e.user_name")}
            ORDER BY e.event_timestamp DESC, e.event_id DESC
            LIMIT %s
            """,
            (*_employee_username_params(identifier), min(max(limit, 1), 100)),
        ).fetchall()

    events = []
    for row in rows:
        details = row["details"] if isinstance(row["details"], dict) else {}
        evidence = (
            row["extracted_evidence"]
            if isinstance(row["extracted_evidence"], dict)
            else {}
        )
        risk_score = row["risk_score"]
        processed_at = row["processed_at"]
        events.append({
            "event_id": row["event_id"],
            "event_timestamp": (
                row["event_timestamp"].isoformat()
                if row["event_timestamp"]
                else None
            ),
            "host_name": row["host_name"],
            "user_name": row["user_name"],
            "event_code": row["event_code"],
            "event_category": row["event_category"] or "FILE_ACTIVITY",
            "file_path": (
                evidence.get("file_path")
                or details.get("file_path")
                or details.get("ObjectName")
            ),
            "operation": (
                evidence.get("file_operation")
                or details.get("file_operation")
                or "File access"
            ),
            "processing_status": (
                "PENDING"
                if processed_at is None
                else "ASSESSED"
                if risk_score is not None
                else "PROCESSED"
            ),
            "risk_score": float(risk_score) if risk_score is not None else None,
            "risk_level": row["risk_level"],
        })

    return {
        "count": len(events),
        "events": events,
        "note": (
            None
            if events
            else "No live file events were found for your monitored Windows account."
        ),
    }


# ── Login activity ────────────────────────────────────────────────────────────

@router.get("/login-events")
def employee_login_events(
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Return recent collected Windows logon events for the authenticated employee."""
    if current_user.get("account_type") == "cert":
        return {
            "count": 0,
            "events": [],
            "note": "CERT Login Agent history is available in Historical Analysis.",
        }

    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "count": 0,
            "events": [],
            "note": "No monitored Windows username is linked to this account.",
        }

    with db() as conn:
        rows = conn.execute(
            f"""
            SELECT event_id, event_timestamp, host_name, event_code, event_source
            FROM security_events
            WHERE {_employee_username_filter("user_name")}
              AND event_code IN ('4624', '4625')
            ORDER BY event_timestamp DESC, event_id DESC
            LIMIT %s
            """,
            (*_employee_username_params(identifier), min(max(limit, 1), 100)),
        ).fetchall()

    events = [
        {
            "event_id": row["event_id"],
            "event_timestamp": (
                row["event_timestamp"].isoformat()
                if row["event_timestamp"]
                else None
            ),
            "host_name": row["host_name"],
            "event_code": row["event_code"],
            "event_source": row["event_source"],
            "result": (
                "Successful login"
                if str(row["event_code"]) == "4624"
                else "Failed login"
            ),
        }
        for row in rows
    ]
    return {
        "count": len(events),
        "events": events,
        "note": (
            None
            if events
            else "No collected Windows logon events were found for this account."
        ),
    }


# ── Live device and network activity ─────────────────────────────────────────

@router.get("/device-network-events")
def employee_device_network_events(
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Return device and network events attributed to the authenticated employee."""
    if current_user.get("account_type") == "cert":
        return {
            "count": 0,
            "events": [],
            "note": "CERT device and network history is available in Historical Analysis.",
        }

    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "count": 0,
            "events": [],
            "note": "No monitored Windows username is linked to this account.",
        }

    with db() as conn:
        rows = conn.execute(
            f"""
            SELECT e.event_id, e.event_timestamp, e.host_name, e.user_name,
                   e.event_code, p.event_category, e.details,
                   ass.extracted_evidence, ass.risk_score, ass.risk_level
            FROM security_events AS e
            JOIN live_event_processing AS p
                ON p.event_id = e.event_id
            LEFT JOIN live_event_assessments AS ass
                ON ass.event_id = e.event_id
            WHERE p.event_category IN (
                    'DEVICE_ACTIVITY',
                    'NETWORK_CONNECTION',
                    'NETWORK_BLOCKED'
                )
              AND {_employee_username_filter("e.user_name")}
            ORDER BY e.event_timestamp DESC, e.event_id DESC
            LIMIT %s
            """,
            (*_employee_username_params(identifier), min(max(limit, 1), 100)),
        ).fetchall()

    events = []
    detail_keys = (
        "device_vendor",
        "device_product",
        "device_description",
        "device_action",
        "device_type",
        "application",
        "source_address",
        "source_port",
        "destination_address",
        "destination_port",
        "connection_action",
    )
    for row in rows:
        details = row["details"] if isinstance(row["details"], dict) else {}
        evidence = (
            row["extracted_evidence"]
            if isinstance(row["extracted_evidence"], dict)
            else {}
        )
        events.append({
            "event_id": row["event_id"],
            "event_timestamp": (
                row["event_timestamp"].isoformat()
                if row["event_timestamp"]
                else None
            ),
            "host_name": row["host_name"],
            "event_code": row["event_code"],
            "event_category": row["event_category"],
            "details": {
                key: evidence.get(key) or details.get(key)
                for key in detail_keys
                if evidence.get(key) or details.get(key)
            },
            "risk_score": (
                float(row["risk_score"])
                if row["risk_score"] is not None
                else None
            ),
            "risk_level": row["risk_level"],
        })

    return {
        "count": len(events),
        "events": events,
        "note": (
            None
            if events
            else (
                "No device or network events attributed to your monitored Windows "
                "username were found. Events without a Windows account cannot be "
                "linked to your dashboard."
            )
        ),
    }


# ── Employee notifications ────────────────────────────────────────────────────

@router.get("/notifications")
def employee_notifications(
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Return admin resolution updates for the authenticated employee's incidents."""
    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {
            "count": 0,
            "notifications": [],
            "note": "No monitoring identifier is linked to this account.",
        }

    with db() as conn:
        rows = conn.execute(
            f"""
            SELECT ii.investigation_id, sa.alert_id, sa.risk_level,
                   COALESCE(p.event_category, 'Security Incident') AS incident_type,
                   e.event_code, ii.resolution_decision,
                   ii.employee_visible_comment, ii.resolved_at,
                   COALESCE(au.full_name, au.username) AS resolved_by
            FROM incident_investigations AS ii
            JOIN security_alerts AS sa ON sa.alert_id = ii.alert_id
            LEFT JOIN app_users AS au ON au.user_id = ii.investigated_by
            LEFT JOIN security_events AS e ON e.event_id = sa.event_id
            LEFT JOIN live_event_processing AS p ON p.event_id = sa.event_id
            WHERE {_employee_username_filter("sa.user_name")}
              AND ii.new_status = 'RESOLVED'
              AND (
                  ii.previous_status IS DISTINCT FROM 'RESOLVED'
                  OR ii.resolution_decision IS NOT NULL
                  OR NULLIF(BTRIM(ii.employee_visible_comment), '') IS NOT NULL
              )
            ORDER BY ii.resolved_at DESC, ii.investigation_id DESC
            LIMIT %s
            """,
            (*_employee_username_params(identifier), min(max(limit, 1), 100)),
        ).fetchall()

    notifications = []
    for row in rows:
        decision = row["resolution_decision"]
        message = row["employee_visible_comment"] or (
            f"Resolution decision: {decision}."
            if decision
            else "An administrator resolved this incident."
        )
        notifications.append({
            "notification_id": row["investigation_id"],
            "alert_id": row["alert_id"],
            "incident_type": row["incident_type"],
            "event_code": row["event_code"],
            "risk_level": row["risk_level"],
            "title": f"Incident #{row['alert_id']} resolved",
            "message": message,
            "resolution_decision": decision,
            "resolved_by": row["resolved_by"] or "Security Team",
            "resolved_at": (
                row["resolved_at"].isoformat()
                if row["resolved_at"]
                else None
            ),
        })

    return {"count": len(notifications), "notifications": notifications}


# ── Live incidents ────────────────────────────────────────────────────────────

@router.get("/incidents")
def employee_incidents(
    inc_status: Optional[str] = None,
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Return the authenticated employee's own security alerts.
    employee_id is derived from JWT — never from request parameters.
    internal_notes are excluded.
    """
    identifier = get_employee_identifier(current_user)
    if not identifier:
        return {"count": 0, "incidents": [], "note": "No monitoring identifier linked to this account."}

    conditions = [_employee_username_filter("sa.user_name")]
    params: list = list(_employee_username_params(identifier))

    if inc_status and inc_status in ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"):
        conditions.append("sa.status = %s")
        params.append(inc_status)

    params.append(min(limit, 200))
    where = " AND ".join(conditions)

    with db() as conn:
        rows = conn.execute(f"""
            SELECT sa.alert_id, sa.event_id, sa.user_name, sa.detected_at,
                   COALESCE(ass.risk_score, sa.risk_score) AS risk_score,
                   COALESCE(ass.risk_level, sa.risk_level) AS risk_level,
                   COALESCE(ass.priority, sa.priority) AS priority,
                   COALESCE(ass.scoring_reason, sa.explanation) AS explanation,
                   COALESCE(ass.recommended_action, sa.recommended_action) AS recommended_action,
                   sa.status,
                   ii.resolution_decision, ii.employee_visible_comment, ii.resolved_at,
                   au.full_name AS resolved_by,
                   p.event_category, e.host_name, e.event_code, e.event_timestamp
            FROM security_alerts sa
            LEFT JOIN LATERAL (
                SELECT investigation_id, investigated_by, resolution_decision,
                       employee_visible_comment, resolved_at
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
        return {
            "alert_id": r["alert_id"],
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
            "resolution": {
                "decision": r["resolution_decision"],
                "employee_comment": r["employee_visible_comment"],
                "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
                "resolved_by": r["resolved_by"] or "Security Team",
            } if any((
                r["resolution_decision"],
                r["employee_visible_comment"],
                r["resolved_at"],
            )) else None,
        }

    return {"count": len(rows), "incidents": [fmt(r) for r in rows]}


# ── Incident detail ───────────────────────────────────────────────────────────

@router.get("/incidents/{alert_id}")
def employee_incident_detail(
    alert_id: int,
    current_user: dict = Depends(get_current_user),
):
    """Detail view for a single incident. Only accessible by the owning employee.
    internal_notes are NEVER returned.
    """
    identifier = get_employee_identifier(current_user)
    if not identifier:
        raise HTTPException(status_code=403, detail="No monitoring identifier linked to this account.")

    with db() as conn:
        row = conn.execute(f"""
            SELECT sa.alert_id, sa.event_id, sa.user_name, sa.detected_at,
                   COALESCE(ass.risk_score, sa.risk_score) AS risk_score,
                   COALESCE(ass.risk_level, sa.risk_level) AS risk_level,
                   COALESCE(ass.priority, sa.priority) AS priority,
                   COALESCE(ass.scoring_reason, sa.explanation) AS explanation,
                   COALESCE(ass.recommended_action, sa.recommended_action) AS recommended_action,
                   sa.status,
                   ii.resolution_decision, ii.employee_visible_comment, ii.resolved_at,
                   au.full_name AS resolved_by,
                   p.event_category, p.signal_status, p.classification_reason,
                   e.host_name, e.event_code, e.event_timestamp, e.event_source,
                   ass.scoring_breakdown, ass.extracted_evidence, ass.correlated_events, ass.scoring_mode
            FROM security_alerts sa
            LEFT JOIN LATERAL (
                SELECT investigation_id, investigated_by, resolution_decision,
                       employee_visible_comment, resolved_at
                FROM incident_investigations
                WHERE alert_id = sa.alert_id
                ORDER BY investigation_id DESC
                LIMIT 1
            ) ii ON TRUE
            LEFT JOIN app_users au ON au.user_id = ii.investigated_by
            LEFT JOIN security_events e ON e.event_id = sa.event_id
            LEFT JOIN live_event_processing p ON p.event_id = sa.event_id
            LEFT JOIN live_event_assessments ass ON ass.event_id = sa.event_id
            WHERE sa.alert_id=%s
              AND {_employee_username_filter("sa.user_name")}
        """, (alert_id, *_employee_username_params(identifier))).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="Incident not found or access denied.")

    return {
        "alert_id": row["alert_id"],
        "detected_at": row["detected_at"].isoformat() if row["detected_at"] else None,
        "risk_score": round(float(row["risk_score"]), 1) if row["risk_score"] is not None else None,
        "risk_level": row["risk_level"],
        "priority": row["priority"],
        "incident_type": row["event_category"] or "Security Event",
        "explanation": row["explanation"],
        "recommended_action": row["recommended_action"],
        "status": row["status"],
        "host_name": row["host_name"],
        "event_code": row["event_code"],
        "event_timestamp": row["event_timestamp"].isoformat() if row["event_timestamp"] else None,
        "event_source": row["event_source"],
        "detection_info": {
            "category": row["event_category"],
            "classification_reason": row["classification_reason"],
            "scoring_mode": row["scoring_mode"],
        },
        "resolution": {
            "decision": row["resolution_decision"],
            "employee_comment": row["employee_visible_comment"],
            "resolved_at": row["resolved_at"].isoformat() if row["resolved_at"] else None,
            "resolved_by": row["resolved_by"] or "Security Team",
        } if any((
            row["resolution_decision"],
            row["employee_visible_comment"],
            row["resolved_at"],
        )) else None,
    }


# ── CERT historical analysis ─────────────────────────────────────────────────

@router.get("/cert-analysis")
def cert_analysis(current_user: dict = Depends(get_current_user)):
    """Return CERT historical risk analysis for a CERT user.
    Only available for account_type='cert' accounts.
    Reads from the five approved parquet files — never modifies them.
    """
    if current_user.get("account_type") != "cert":
        raise HTTPException(
            status_code=403,
            detail="CERT historical analysis is only available for CERT user accounts."
        )
    cert_id = current_user.get("cert_user_id")
    if not cert_id:
        raise HTTPException(status_code=404, detail="No CERT user ID linked to this account.")

    results = {}

    for agent_name, parquet_path in PARQUET_FILES.items():
        try:
            if not parquet_path.exists():
                results[agent_name] = {"rows": 0, "error": "Parquet file not found."}
                continue

            df = pd.read_parquet(parquet_path)
            # Case-insensitive match on the 'user' column
            user_df = df[df["user"].str.upper() == cert_id.upper()].copy()

            if user_df.empty:
                results[agent_name] = {"rows": 0, "data": []}
                continue

            if "day" in user_df.columns:
                user_df = user_df.sort_values("day", ascending=False)

            # Identify risk/anomaly columns
            risk_cols = [c for c in user_df.columns
                         if any(k in c.lower() for k in ("anomaly", "score", "flag", "risk", "suspicious", "increase"))]

            # Summary stats
            total_flagged = 0
            if risk_cols:
                total_flagged = int(user_df[risk_cols].gt(0).any(axis=1).sum())

            # Recent day records (limit 30 for dashboard)
            records = user_df.head(30).fillna(0).to_dict(orient="records")
            # Convert date objects to strings for JSON serialization
            for rec in records:
                for k, v in rec.items():
                    if hasattr(v, "isoformat"):
                        rec[k] = v.isoformat()

            results[agent_name] = {
                "rows": len(user_df),
                "risk_columns": risk_cols,
                "recent_days": records,
                "total_flagged_days": total_flagged,
            }

        except Exception as e:
            results[agent_name] = {"error": str(e), "rows": 0}

    return {
        "cert_user_id": cert_id,
        "full_name": current_user.get("full_name"),
        "note": "Historical analysis from CMU CERT r4.1 dataset. This is NOT live monitoring data.",
        "agents": results,
    }
