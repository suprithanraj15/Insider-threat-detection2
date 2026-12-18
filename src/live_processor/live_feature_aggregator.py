"""
Live Windows User-Day Behavioral & Rolling Feature Aggregation.

Aggregates verified PostgreSQL `security_events` + `live_event_processing`
records per employee per calendar day in Asia/Kolkata (IST).

Rules:
- Only uses events explicitly attributed to the employee's `monitored_username`.
- Never invents user attribution for unattributed Windows 5156/5157 WFP events.
- Leaves unavailable CERT channels (email, HTTP URLs, domains, logoffs) as None
  rather than substituting arbitrary zeros.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import PureWindowsPath
from typing import Any, Iterable
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd

IST_TIMEZONE = ZoneInfo("Asia/Kolkata")

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".msi", ".scr", ".com",
}
ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso",
}

UNAVAILABLE_LIVE_FEATURES = (
    "emails_sent",
    "total_email_size",
    "total_attachments",
    "recipient_count",
    "unique_recipients",
    "emails_sent_clean_zscore",
    "web_visits",
    "unique_urls",
    "unique_domains",
    "web_visits_clean_zscore",
    "high_web_days_prev7",
    "high_web_days_prev14",
    "network_persistence_ratio",
    "web_visits_prev7_mean",
    "web_visits_prev14_mean",
    "personal_web_ratio",
    "personal_url_ratio",
    "personal_domain_ratio",
    "logon_logoffs",
)

LOGIN_CODES = {"4624", "4625", "4648"}
FILE_CODES = {"4663", "4656"}
DEVICE_CODES = {"6416", "1010", "2003", "2010", "2100", "2101", "2105", "2106"}
NETWORK_CODES = {"5156", "5157"}


def _to_ist(ts: Any) -> datetime | None:
    if ts is None:
        return None
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if not isinstance(ts, datetime):
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(IST_TIMEZONE)


def _row_dict(row: Any) -> dict:
    if isinstance(row, dict):
        return row
    return dict(row)


def _extract_file_path(event: dict) -> str:
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    proc_ev = event.get("processing_evidence") if isinstance(event.get("processing_evidence"), dict) else {}
    return str(
        proc_ev.get("file_path")
        or details.get("file_path")
        or details.get("ObjectName")
        or ""
    ).strip()


def _extract_device_action(event: dict, code: str) -> str:
    details = event.get("details") if isinstance(event.get("details"), dict) else {}
    action = str(details.get("device_action") or "").strip().upper()
    if action in ("CONNECTED", "DISCONNECTED"):
        return action
    if code in ("2003", "2100", "2101", "6416"):
        return "CONNECTED"
    if code in ("1010", "2105", "2106"):
        return "DISCONNECTED"
    return "OTHER"


def _classify_domain(event: dict) -> str:
    code = str(event.get("event_code") or "").strip()
    category = str(event.get("event_category") or "").strip().upper()
    if category in ("LOGON_SUCCESS", "LOGON_FAILURE") or code in LOGIN_CODES:
        return "LOGIN"
    if category == "FILE_ACTIVITY" or code in FILE_CODES:
        return "FILE"
    if category == "DEVICE_ACTIVITY" or code in DEVICE_CODES:
        return "DEVICE"
    if category in ("NETWORK_CONNECTION", "NETWORK_BLOCKED") or code in NETWORK_CODES:
        return "NETWORK"
    return "OTHER"


def load_live_user_events(
    conn,
    monitored_username: str,
    lookback_days: int = 60,
) -> list[dict]:
    """Load attributed Windows events for `monitored_username` from PostgreSQL."""
    short_name = monitored_username.rsplit("\\", 1)[-1]
    rows = conn.execute(
        """
        SELECT e.event_id,
               e.event_timestamp,
               e.host_name,
               e.user_name,
               e.event_source,
               e.event_type,
               e.event_code,
               e.details,
               p.event_category,
               p.signal_status,
               p.evidence AS processing_evidence
        FROM security_events AS e
        LEFT JOIN live_event_processing AS p ON p.event_id = e.event_id
        WHERE (
            LOWER(e.user_name) = LOWER(%s)
            OR LOWER(SPLIT_PART(e.user_name, CHR(92), 2)) = LOWER(%s)
        )
          AND e.event_timestamp >= (
              ((now() AT TIME ZONE 'Asia/Kolkata')::date - %s)
              AT TIME ZONE 'Asia/Kolkata'
          )
        ORDER BY e.event_timestamp ASC, e.event_id ASC
        """,
        (monitored_username, short_name, max(1, int(lookback_days))),
    ).fetchall()
    return [_row_dict(r) for r in rows]


def load_unattributed_network_summary(conn, window_days: int = 30) -> dict:
    """Summarize unattributed Windows 5156/5157 WFP telemetry separately from employees."""
    row = conn.execute(
        """
        SELECT
            count(*) AS total_unattributed,
            count(*) FILTER (
                WHERE e.event_code = '5156' OR p.event_category = 'NETWORK_CONNECTION'
            ) AS permitted_count,
            count(*) FILTER (
                WHERE e.event_code = '5157' OR p.event_category = 'NETWORK_BLOCKED'
            ) AS blocked_count,
            count(DISTINCT NULLIF(e.details->>'application', '')) AS distinct_applications,
            count(DISTINCT NULLIF(e.details->>'destination_address', '')) AS distinct_destinations,
            max(e.event_timestamp) AS latest_at
        FROM security_events AS e
        LEFT JOIN live_event_processing AS p ON p.event_id = e.event_id
        WHERE e.user_name IS NULL
          AND (
              e.event_code IN ('5156', '5157')
              OR p.event_category IN ('NETWORK_CONNECTION', 'NETWORK_BLOCKED')
          )
          AND e.event_timestamp >= (
              ((now() AT TIME ZONE 'Asia/Kolkata')::date - %s)
              AT TIME ZONE 'Asia/Kolkata'
          )
        """,
        (max(1, int(window_days) - 1),),
    ).fetchone()
    r = _row_dict(row) if row else {}
    latest = r.get("latest_at")
    return {
        "total_unattributed_30d": int(r.get("total_unattributed") or 0),
        "permitted_count_30d": int(r.get("permitted_count") or 0),
        "blocked_count_30d": int(r.get("blocked_count") or 0),
        "distinct_applications_30d": int(r.get("distinct_applications") or 0),
        "distinct_destinations_30d": int(r.get("distinct_destinations") or 0),
        "latest_at": latest.isoformat() if hasattr(latest, "isoformat") else None,
        "attribution_status": "UNATTRIBUTED_HOST_TELEMETRY",
        "reason": (
            "Windows Filtering Platform (5156/5157) events omit interactive user "
            "identity in Security XML and remain unattributed to avoid guessing."
        ),
    }


def aggregate_live_user_day_features(
    events: Iterable[dict],
    user_label: str = "USER",
    min_baseline_days: int = 3,
) -> pd.DataFrame:
    """
    Aggregate attributed live Windows events into IST user-day feature rows
    with strictly past-only rolling baselines and explicit None for unavailable
    CERT features.
    """
    daily_buckets: dict[Any, dict] = {}

    for raw in events:
        event = _row_dict(raw)
        ist_ts = _to_ist(event.get("event_timestamp"))
        if ist_ts is None:
            continue

        day = ist_ts.date()
        if day not in daily_buckets:
            daily_buckets[day] = {
                "day": day,
                "total_events": 0,
                "logon_events": 0,
                "logon_logins": 0,
                "logon_failures": 0,
                "after_hours_logons": 0,
                "weekend_logons": 0,
                "logon_pcs": set(),
                "file_events": 0,
                "file_pcs": set(),
                "file_paths": set(),
                "file_extensions": set(),
                "executable_files": 0,
                "archive_files": 0,
                "device_events": 0,
                "device_pcs": set(),
                "device_connects": 0,
                "device_disconnects": 0,
                "attributed_network_events": 0,
                "attributed_network_permitted": 0,
                "attributed_network_blocked": 0,
                "service_events": 0,
            }

        bucket = daily_buckets[day]
        bucket["total_events"] += 1

        code = str(event.get("event_code") or "").strip()
        category = str(event.get("event_category") or "").strip().upper()
        host = str(event.get("host_name") or "").strip()
        details = event.get("details") if isinstance(event.get("details"), dict) else {}
        domain = _classify_domain(event)

        if domain == "LOGIN":
            bucket["logon_events"] += 1
            if code == "4625" or category == "LOGON_FAILURE":
                bucket["logon_failures"] += 1
            else:
                bucket["logon_logins"] += 1
            if ist_ts.hour < 9 or ist_ts.hour >= 18:
                bucket["after_hours_logons"] += 1
            if ist_ts.weekday() >= 5:
                bucket["weekend_logons"] += 1
            workstation = str(details.get("workstation") or host).strip()
            if workstation and workstation != "-":
                bucket["logon_pcs"].add(workstation.upper())

        elif domain == "FILE":
            bucket["file_events"] += 1
            if host:
                bucket["file_pcs"].add(host.upper())
            fp = _extract_file_path(event)
            if fp:
                bucket["file_paths"].add(fp.casefold())
                ext = PureWindowsPath(fp).suffix.lower()
                if ext:
                    bucket["file_extensions"].add(ext)
                    if ext in EXECUTABLE_EXTENSIONS:
                        bucket["executable_files"] += 1
                    elif ext in ARCHIVE_EXTENSIONS:
                        bucket["archive_files"] += 1

        elif domain == "DEVICE":
            bucket["device_events"] += 1
            if host:
                bucket["device_pcs"].add(host.upper())
            action = _extract_device_action(event, code)
            if action == "CONNECTED":
                bucket["device_connects"] += 1
            elif action == "DISCONNECTED":
                bucket["device_disconnects"] += 1

        elif domain == "NETWORK":
            bucket["attributed_network_events"] += 1
            if code == "5157" or category == "NETWORK_BLOCKED":
                bucket["attributed_network_blocked"] += 1
            else:
                bucket["attributed_network_permitted"] += 1

        elif category in ("SERVICE_INSTALLED", "SERVICE_START_TYPE_CHANGED") or code in ("7040", "7045"):
            bucket["service_events"] += 1

    if not daily_buckets:
        return pd.DataFrame()

    ordered_days = sorted(daily_buckets.keys())
    rows: list[dict] = []

    for idx, day in enumerate(ordered_days):
        b = daily_buckets[day]
        logon_n = b["logon_events"]
        file_n = b["file_events"]
        device_n = b["device_events"]
        connect_n = b["device_connects"]
        disconnect_n = b["device_disconnects"]
        total_activity = logon_n + file_n + device_n

        # Strictly past days within [day - 7, day - 1] and [day - 30, day - 1]
        prior_7d = [
            daily_buckets[d]
            for d in ordered_days[:idx]
            if timedelta(days=1) <= (day - d) <= timedelta(days=7)
        ]
        prior_30d = [
            daily_buckets[d]
            for d in ordered_days[:idx]
            if timedelta(days=1) <= (day - d) <= timedelta(days=30)
        ]

        def _rolling_stats(metric_key: str, current_val: int) -> tuple[float | None, float | None, float | None, str]:
            # Rolling 7-day baseline (only when prior 7-day window has observed days)
            if prior_7d:
                prev7_mean = float(np.mean([p[metric_key] for p in prior_7d]))
                change_7d = (
                    (current_val - prev7_mean) / prev7_mean
                    if prev7_mean > 0
                    else (float(current_val) if current_val > 0 else 0.0)
                )
            else:
                prev7_mean = None
                change_7d = None

            # Past-only z-score (requires >= min_baseline_days prior days)
            if len(prior_30d) < min_baseline_days:
                return prev7_mean, change_7d, None, "insufficient_history"

            vals = np.array([float(p[metric_key]) for p in prior_30d], dtype=float)
            mean_val = float(np.mean(vals))
            std_val = float(np.std(vals, ddof=0))
            if std_val > 0:
                return prev7_mean, change_7d, float((current_val - mean_val) / std_val), "available"
            if current_val == mean_val:
                return prev7_mean, change_7d, 0.0, "flat_baseline"
            return prev7_mean, change_7d, None, "zero_variance_baseline"

        logon_prev7, logon_chg7, logon_z, logon_base_status = _rolling_stats("logon_events", logon_n)
        file_prev7, file_chg7, file_z, file_base_status = _rolling_stats("file_events", file_n)
        device_prev7, device_chg7, device_z, device_base_status = _rolling_stats("device_events", device_n)

        prior_30d_totals = [
            p["logon_events"] + p["file_events"] + p["device_events"]
            for p in prior_30d
        ]
        if len(prior_30d_totals) >= min_baseline_days:
            t_mean = float(np.mean(prior_30d_totals))
            t_std = float(np.std(prior_30d_totals, ddof=0))
            total_z = float((total_activity - t_mean) / t_std) if t_std > 0 else (0.0 if total_activity == t_mean else None)
        else:
            total_z = None

        available_z = [z for z in (logon_z, file_z, device_z) if z is not None]
        clean_dev = float(np.sqrt(np.mean(np.square(available_z)))) if len(available_z) >= 2 else None

        ratio_after_hours = (b["after_hours_logons"] / logon_n) if logon_n > 0 else None
        connect_disconnect_ratio = (
            connect_n / disconnect_n
            if disconnect_n > 0
            else (float(connect_n) if connect_n > 0 else None)
        )

        row = {
            "user": user_label,
            "day": pd.Timestamp(day),
            "day_str": day.isoformat(),
            "total_events": b["total_events"],
            "total_activity": total_activity,
            "total_activity_clean_zscore": total_z,
            "clean_behavior_deviation": clean_dev,
            "service_events": b["service_events"],
            # Login domain
            "logon_events": logon_n,
            "total_logon_events": logon_n,
            "logon_logins": b["logon_logins"],
            "logon_failures": b["logon_failures"],
            "logon_logoffs": None,
            "logon_pc_count": len(b["logon_pcs"]),
            "unique_logon_pcs": len(b["logon_pcs"]),
            "after_hours_logons": b["after_hours_logons"],
            "weekend_logons": b["weekend_logons"],
            "after_hours_logon_ratio": ratio_after_hours,
            "logon_events_prev7_mean": logon_prev7,
            "logon_events_change_7d": logon_chg7,
            "logon_events_clean_zscore": logon_z,
            "login_baseline_status": logon_base_status,
            # File domain
            "file_events": file_n,
            "file_pc_count": len(b["file_pcs"]),
            "unique_files": len(b["file_paths"]),
            "unique_file_extensions": len(b["file_extensions"]),
            "executable_files": b["executable_files"],
            "archive_files": b["archive_files"],
            "file_events_prev7_mean": file_prev7,
            "file_events_change_7d": file_chg7,
            "file_events_clean_zscore": file_z,
            "file_baseline_status": file_base_status,
            # Device domain
            "device_events": device_n,
            "device_pc_count": len(b["device_pcs"]),
            "device_connects": connect_n,
            "device_disconnects": disconnect_n,
            "connect_events": connect_n,
            "disconnect_events": disconnect_n,
            "connect_disconnect_ratio": connect_disconnect_ratio,
            "device_activity_ratio": (device_n / total_activity) if total_activity > 0 else None,
            "device_events_prev7_mean": device_prev7,
            "device_events_change_7d": device_chg7,
            "device_events_clean_zscore": device_z,
            "device_baseline_status": device_base_status,
            # Network domain (attributed only; HTTP/web features stay None)
            "attributed_network_events": b["attributed_network_events"],
            "attributed_network_permitted": b["attributed_network_permitted"],
            "attributed_network_blocked": b["attributed_network_blocked"],
            "prior_days_observed": len(prior_30d),
            "unavailable_features": list(UNAVAILABLE_LIVE_FEATURES),
        }
        for unavail in UNAVAILABLE_LIVE_FEATURES:
            row.setdefault(unavail, None)
        rows.append(row)

    return pd.DataFrame(rows)
