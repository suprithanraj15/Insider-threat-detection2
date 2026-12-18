from pathlib import Path
from datetime import datetime, time, timedelta, timezone
import os
import re
import argparse

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

try:
    from src.live_processor.event_evidence import (
        extract_service_evidence,
        extract_device_evidence,
        extract_file_evidence,
    )
except ImportError:
    from event_evidence import (
        extract_service_evidence,
        extract_device_evidence,
        extract_file_evidence,
    )


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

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

BATCH_SIZE = 100
SCORABLE_EVENT_CATEGORIES = (
    "SERVICE_INSTALLED",
    "SERVICE_START_TYPE_CHANGED",
    "LOGON_SUCCESS",
    "LOGON_FAILURE",
    "DEVICE_ACTIVITY",
    "FILE_ACTIVITY",
)
CORRELATION_WINDOW = timedelta(minutes=5)

# Configurable failed login thresholds
FAILED_LOGIN_WINDOW = timedelta(minutes=5)
FAILED_LOGIN_BURST_REPEAT_COUNT = 3
FAILED_LOGIN_BURST_HIGH_COUNT = 5

# Configurable bulk file activity thresholds
FILE_ACTIVITY_WINDOW = timedelta(minutes=5)
FILE_CREATION_BURST_COUNT = 10     # 10 or more creations in window
FILE_COPY_BURST_COUNT = 20         # 20 or more copies in window
FILE_DOWNLOAD_BURST_COUNT = 11      # More than 10 distinct downloads in window

MEDIUM_THRESHOLD = 30.0
HIGH_THRESHOLD = 60.0
IST_TIMEZONE = timezone(timedelta(hours=5, minutes=30))
NORMAL_LOGIN_START = time(9, 0)
NORMAL_LOGIN_END = time(18, 0)

# Suspicious locations commonly abused for service persistence.
SUSPICIOUS_PATH_PATTERNS = [
    r"[\\/](?:Users|AppData|Temp|Temporary Internet Files|PerfLogs)[\\/]",
    r"[\\/]ProgramData[\\/][^\\/]+\.exe$",
]

# Command and scripting interpreters used as service binaries.
SCRIPT_RUNNER_PATTERNS = [
    r"cmd(?:\.exe)?",
    r"powershell(?:\.exe)?",
    r"pwsh(?:\.exe)?",
    r"wscript(?:\.exe)?",
    r"cscript(?:\.exe)?",
    r"mshta(?:\.exe)?",
    r"rundll32(?:\.exe)?",
    r"certutil(?:\.exe)?",
    r"bitsadmin(?:\.exe)?",
]



# --------------------------------------------------
# WHITELISTS — known-good services and devices
# --------------------------------------------------
# These are organizational allow-lists. Events matching a whitelisted
# service or device are still assessed (recorded in live_event_assessments)
# but are scored LOW and do not generate alerts (only MEDIUM/HIGH alert).
# Administrators should edit these lists to match their environment.

# Whitelisted service names (matched case-insensitively).
# Examples: Windows Update, print spooler, event log, task scheduler.
WHITELISTED_SERVICE_NAMES = {
    "windows update",
    "defragsvc",
    "sysmain",
    "spooler",
    "eventlog",
    "schedule",
    "wuauserv",
    "bits",
    "cryptsvc",
    "msiserver",
}

# Whitelisted device instance IDs or container names (matched case-insensitively
# as a substring). Add known-good USB devices here so they don't generate noise.
WHITELISTED_DEVICE_IDS = {
    # Example: "vid_046d&pid_082d",  # Logitech webcam
}


def is_service_whitelisted(service_name: str) -> bool:
    """Return True if the service name matches a whitelisted entry."""
    if not service_name:
        return False
    name = service_name.strip().casefold()
    return name in WHITELISTED_SERVICE_NAMES


def is_device_whitelisted(evidence: dict) -> bool:
    """Return True if the device evidence matches a whitelisted entry."""
    if not evidence:
        return False
    instance_id = str(evidence.get("instance_id", "") or "")
    container_name = str(evidence.get("device_container_name", "") or "")
    for wid in WHITELISTED_DEVICE_IDS:
        wid_lower = wid.casefold()
        if wid_lower and (wid_lower in instance_id.casefold() or wid_lower in container_name.casefold()):
            return True
    return False

# --------------------------------------------------
# FETCH PROCESSED EVENTS
# --------------------------------------------------

def fetch_processed_events(conn, limit=BATCH_SIZE, oldest_first=False):
    """Fetch unassessed Windows review signals supported by the live rules."""

    category_placeholders = ", ".join(
        ["%s"] * len(SCORABLE_EVENT_CATEGORIES)
    )
    direction = "ASC" if oldest_first else "DESC"
    return conn.execute(
        f"""
        SELECT
            e.event_id,
            e.event_timestamp,
            e.host_name,
            e.user_name,
            e.event_source,
            e.event_code,
            e.details,
            p.event_category,
            p.signal_status,
            p.classification_reason,
            p.evidence
        FROM live_event_processing AS p
        JOIN security_events AS e
            ON e.event_id = p.event_id
        WHERE p.signal_status = 'REVIEW_SIGNAL'
          AND p.event_category IN ({category_placeholders})
          AND NOT EXISTS (
              SELECT 1
              FROM live_event_assessments AS a
              WHERE a.event_id = e.event_id
          )
        ORDER BY e.event_timestamp {direction}, e.event_id {direction}
        LIMIT %s
        """,
        (*SCORABLE_EVENT_CATEGORIES, limit),
    ).fetchall()


# --------------------------------------------------
# EXTRACT SERVICE EVIDENCE
# --------------------------------------------------

def get_service_evidence(event):
    """Extract service details from the stored Windows event message."""

    stored_evidence = event.get("evidence") or {}
    message = stored_evidence.get("message") or ""

    return extract_service_evidence(message)


def get_device_evidence(event):
    """Extract structured device details from stored evidence / details."""
    stored = event.get("evidence") or {}
    if not isinstance(stored, dict):
        stored = {}
    stored_details = stored.get("details")
    if not isinstance(stored_details, dict):
        stored_details = {}
    event_details = event.get("details")
    if not isinstance(event_details, dict):
        event_details = {}
    details = {**stored, **stored_details, **event_details}
    return extract_device_evidence({"details": details})


def _device_identity(evidence):
    """Return a stable per-device identifier, or None when identity is unavailable."""
    for key in ("instance_id", "device_serial"):
        value = evidence.get(key)
        if value and str(value).strip():
            return str(value).strip().casefold()
    return None


def get_file_evidence(event):
    """Extract structured file details from stored evidence / details."""
    stored = event.get("evidence") or {}
    if not isinstance(stored, dict):
        stored = {}
    stored_details = stored.get("details")
    if not isinstance(stored_details, dict):
        stored_details = {}
    event_details = event.get("details")
    if not isinstance(event_details, dict):
        event_details = {}
    details = {**stored, **stored_details, **event_details}
    return extract_file_evidence({"details": details})


def _is_file_download(evidence):
    operation = str(evidence.get("file_operation") or "").strip().upper()
    return operation in ("DOWNLOAD", "DOWNLOADED") or (
        operation in ("CREATED", "MODIFIED")
        and bool(evidence.get("is_browser_download"))
    )


def _file_operation_identities(records, operations):
    identities = set()
    for record in records:
        operation = str(record.get("file_operation") or "").strip().upper()
        if operation not in operations:
            continue

        path = str(record.get("file_path") or "").strip().casefold()
        if path:
            identities.add(("path", path))
        elif record.get("event_id") is not None:
            identities.add(("event", record["event_id"]))
    return identities


# --------------------------------------------------
# CORRELATE EVENTS
# --------------------------------------------------

def correlate_events(events):
    """
    Correlate events on the same host within the correlation window:
    1. Service installation (7045) and start-type modification (7040) on the same host and service.
    2. Failed login attempts (4625 / LOGON_FAILURE) on the same user and host within 5 minutes.
    3. Failed logins followed by successful login (4624 / LOGON_SUCCESS) on the same user and host.
    4. Device activities (DEVICE_ACTIVITY) on the same host within the correlation window.
    5. File activities (FILE_ACTIVITY) and correlation with device connections (removable drive exfiltration).

    Correlation is contextual evidence, not proof of maliciousness.
    """

    assessed = []

    for event in events:
        category = event.get("event_category")

        if category == "DEVICE_ACTIVITY":
            evidence = get_device_evidence(event)
        elif category == "FILE_ACTIVITY":
            evidence = get_file_evidence(event)
        else:
            evidence = get_service_evidence(event)

        service_name = evidence.get("service_name")
        matches = []

        # 1. Service lifecycle correlation
        if (
            category in ("SERVICE_INSTALLED", "SERVICE_START_TYPE_CHANGED")
            and service_name
        ):
            for other in events:
                if other["event_id"] == event["event_id"]:
                    continue

                if (other.get("host_name") or "").casefold() != (
                    event.get("host_name") or ""
                ).casefold():
                    continue

                if other["event_category"] not in (
                    "SERVICE_INSTALLED",
                    "SERVICE_START_TYPE_CHANGED",
                ):
                    continue

                other_evidence = get_service_evidence(other)

                if (other_evidence.get("service_name") or "").casefold() != (
                    service_name
                ).casefold():
                    continue

                if (
                    event["event_timestamp"] is None
                    or other["event_timestamp"] is None
                ):
                    continue

                time_difference = abs(
                    event["event_timestamp"] - other["event_timestamp"]
                )

                event_codes = {
                    str(event["event_code"]),
                    str(other["event_code"]),
                }

                if (
                    timedelta(0) < time_difference <= CORRELATION_WINDOW
                    and event_codes == {"7040", "7045"}
                ):
                    matches.append(
                        {
                            "event_id": other["event_id"],
                            "event_code": other["event_code"],
                            "event_category": other.get("event_category"),
                            "event_timestamp": other["event_timestamp"],
                        }
                    )

        # 2. Failed login aggregation and failure-then-success correlation
        elif category in ("LOGON_FAILURE", "LOGON_SUCCESS"):
            user = (event.get("user_name") or "").casefold()
            host = (event.get("host_name") or "").casefold()

            for other in events:
                if other["event_id"] == event["event_id"]:
                    continue

                other_user = (other.get("user_name") or "").casefold()
                other_host = (other.get("host_name") or "").casefold()

                # Match on same user (or same host if user is unknown/blank)
                if user and other_user:
                    if user != other_user:
                        continue
                elif host != other_host:
                    continue

                if other.get("event_category") not in ("LOGON_FAILURE", "LOGON_SUCCESS"):
                    continue

                if (
                    event["event_timestamp"] is None
                    or other["event_timestamp"] is None
                ):
                    continue

                time_difference = abs(
                    event["event_timestamp"] - other["event_timestamp"]
                )

                if timedelta(0) < time_difference <= FAILED_LOGIN_WINDOW:
                    matches.append(
                        {
                            "event_id": other["event_id"],
                            "event_code": other["event_code"],
                            "event_category": other.get("event_category"),
                            "event_timestamp": other["event_timestamp"],
                        }
                    )

        # 3. Device activity correlation (e.g. repeated connect/disconnect on same host)
        elif category == "DEVICE_ACTIVITY":
            host = (event.get("host_name") or "").casefold()

            for other in events:
                if other["event_id"] == event["event_id"]:
                    continue

                other_host = (other.get("host_name") or "").casefold()
                if host != other_host:
                    continue

                if other.get("event_category") not in ("DEVICE_ACTIVITY", "FILE_ACTIVITY"):
                    continue

                if (
                    event["event_timestamp"] is None
                    or other["event_timestamp"] is None
                ):
                    continue

                time_difference = abs(
                    event["event_timestamp"] - other["event_timestamp"]
                )

                if timedelta(0) < time_difference <= CORRELATION_WINDOW:
                    match = {
                        "event_id": other["event_id"],
                        "event_code": other["event_code"],
                        "event_category": other.get("event_category"),
                        "event_timestamp": other["event_timestamp"],
                    }
                    if other.get("event_category") == "DEVICE_ACTIVITY":
                        other_evidence = get_device_evidence(other)
                        match["device_identity"] = _device_identity(other_evidence)
                        match["device_action"] = str(
                            other_evidence.get("device_action") or ""
                        ).strip().upper()
                    matches.append(match)

        # 4. File activity correlation (bulk files and USB transfer correlation)
        elif category == "FILE_ACTIVITY":
            user = (event.get("user_name") or "").casefold()
            host = (event.get("host_name") or "").casefold()
            if not host:
                continue

            for other in events:
                if other["event_id"] == event["event_id"]:
                    continue

                other_host = (other.get("host_name") or "").casefold()
                if host != other_host:
                    continue

                # Match other file operations or device connections
                other_category = other.get("event_category")
                if other_category not in ("FILE_ACTIVITY", "DEVICE_ACTIVITY"):
                    continue
                if other_category == "FILE_ACTIVITY":
                    other_user = (other.get("user_name") or "").casefold()
                    if not user or not other_user or user != other_user:
                        continue

                if (
                    event["event_timestamp"] is None
                    or other["event_timestamp"] is None
                ):
                    continue

                time_difference = abs(
                    event["event_timestamp"] - other["event_timestamp"]
                )

                if timedelta(0) < time_difference <= FILE_ACTIVITY_WINDOW:
                    match = {
                        "event_id": other["event_id"],
                        "event_code": other["event_code"],
                        "event_category": other_category,
                        "event_timestamp": other["event_timestamp"],
                    }
                    if other_category == "FILE_ACTIVITY":
                        other_evidence = get_file_evidence(other)
                        match["file_operation"] = other_evidence.get("file_operation")
                        match["is_browser_download"] = other_evidence.get(
                            "is_browser_download", False
                        )
                        match["file_path"] = other_evidence.get("file_path")
                    matches.append(match)

        assessed.append(
            {
                "event": event,
                "extracted_evidence": evidence,
                "correlated_events": matches,
            }
        )

    return assessed


# --------------------------------------------------
# LIVE EVENT SCORING ENGINE
# --------------------------------------------------

def evaluate_path_suspiciousness(file_path: str) -> tuple[float, list[str]]:
    """
    Evaluate a service binary path against persistence-related patterns.

    Returns:
        (score_increment, list_of_reasons)
    """

    if not file_path:
        return 0.0, []

    reasons = []
    increment = 0.0

    # Check for command or scripting interpreters.
    for pattern in SCRIPT_RUNNER_PATTERNS:
        if re.search(r"\b" + pattern + r"\b", file_path, re.IGNORECASE):
            increment += 40.0
            reasons.append(
                f"Service invokes scripting interpreter ({pattern})"
            )
            break

    # Check for user-writable or temporary locations.
    for pattern in SUSPICIOUS_PATH_PATTERNS:
        if re.search(pattern, file_path, re.IGNORECASE):
            increment += 35.0
            reasons.append(
                "Service binary is located in a user/temporary directory."
            )
            break

    return increment, reasons


def _rule_description(rule_key: str) -> str:
    """Human-readable description for each scoring rule component."""
    descriptions = {
        "base_lifecycle_signal": "Windows service lifecycle event detected (base signal).",
        "correlated_lifecycle_modification": "Correlated service install and start-type change on same host within 5 minutes.",
        "suspicious_service_path": "Service binary located in a user-writable or temporary directory.",
        "non_system_service_account": "Service configured under a non-standard user account (not LocalSystem/LocalService/NetworkService).",
        "auto_start_persistence": "Service configured for automatic start — possible persistence mechanism.",
        "unusual_login_time": "Successful login outside the configured 09:00–18:00 IST work window.",
        "failed_login_burst": "Multiple failed login attempts detected within a short time window.",
        "failed_login_burst_repeat": "3 or more failed login attempts within 5 minutes.",
        "failed_login_burst_high": "5 or more failed login attempts within 5 minutes (elevated risk).",
        "device_activity": "Removable device activity detected.",
        "usb_storage_device": "USB storage device recognized; connection alone does not establish data transfer.",
        "device_frequent_reconnect": "Repeated connect/disconnect transitions for the same identified device within 5 minutes.",
        "file_activity": "File system access or operation recorded.",
        "browser_download": "File creation in browser download directory (incoming data).",
        "file_download": "A file download or incoming file write was identified.",
        "after_hours_file_download": "File download occurred outside the 09:00–18:00 IST work window.",
        "late_night_file_download": "File download occurred at or after 23:00 IST.",
        "bulk_file_download": "High-volume file download burst (10+ downloads within 5 minutes).",
        "removable_drive_transfer": "File transfer or write operation targeting removable storage drive.",
        "bulk_file_creation": "High-volume file creation burst (10+ files within 5 minutes).",
        "bulk_file_copy": "High-volume file copying burst (20+ files within 5 minutes).",
        "usb_file_transfer_correlated": "File write activity temporally correlated with active USB storage connection.",
    }
    return descriptions.get(rule_key, rule_key.replace("_", " ").title())


def _event_time_ist(event_timestamp):
    if isinstance(event_timestamp, str):
        try:
            event_timestamp = datetime.fromisoformat(
                event_timestamp.replace("Z", "+00:00")
            )
        except ValueError:
            return None

    if not isinstance(event_timestamp, datetime):
        return None
    if event_timestamp.tzinfo is None:
        event_timestamp = event_timestamp.replace(tzinfo=timezone.utc)

    return event_timestamp.astimezone(IST_TIMEZONE).time().replace(tzinfo=None)


def score_event(event, correlated_events, extracted_evidence):
    """
    Score validated live Windows event categories.

    Historical CERT agents are not automatically applicable to these raw
    Windows event records; only the configured live rules are used.
    """

    if event["signal_status"] != "REVIEW_SIGNAL":
        return {
            "assessment_status": "NOT_ASSESSED",
            "risk_score": None,
            "risk_level": None,
            "priority": None,
            "scoring_reason": (
                "No configured review signal matched for this event code."
            ),
            "recommended_action": None,
            "scoring_breakdown": {},
            "triggered_rules": [],
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }

    category = event["event_category"]

    if category not in (
        "SERVICE_INSTALLED",
        "SERVICE_START_TYPE_CHANGED",
        "LOGON_SUCCESS",
        "LOGON_FAILURE",
        "DEVICE_ACTIVITY",
        "FILE_ACTIVITY",
    ):
        return {
            "assessment_status": "UNSCORED",
            "risk_score": None,
            "risk_level": None,
            "priority": None,
            "scoring_reason": (
                f"Event category {category} has no validated scoring rule."
            ),
            "recommended_action": None,
            "scoring_breakdown": {},
            "triggered_rules": [],
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }

    # --- LOGON_SUCCESS: unusual time detection ---
    if category == "LOGON_SUCCESS":
        local_time = _event_time_ist(event.get("event_timestamp"))
        if local_time is not None and (
            local_time < NORMAL_LOGIN_START or local_time > NORMAL_LOGIN_END
        ):
            base_score = HIGH_THRESHOLD
            breakdown = {"unusual_login_time": base_score}
            total_score = base_score
            triggered_rules = [{
                "rule": "unusual_login_time",
                "score": base_score,
                "description": _rule_description("unusual_login_time"),
            }]
            return {
                "assessment_status": "UNUSUAL_LOGIN_TIME_MEDIUM",
                "risk_score": round(total_score, 2),
                "risk_level": "MEDIUM",
                "priority": "P2",
                "scoring_reason": f"Login at {local_time.strftime('%H:%M')} IST is outside the configured work window (09:00–18:00 IST). This is a medium-priority review signal, not proof of malicious activity.",
                "recommended_action": "Promptly verify whether the login was authorized and review its source, device, and surrounding account activity.",
                "scoring_breakdown": breakdown,
                "triggered_rules": triggered_rules,
                "detection_source": "Live Windows Rule-Based Risk Engine",
            }
        else:
            return {
                "assessment_status": "ROUTINE_LOGON",
                "risk_score": None,
                "risk_level": None,
                "priority": None,
                "scoring_reason": "Logon during normal working hours — no anomaly detected.",
                "recommended_action": None,
                "scoring_breakdown": {},
                "triggered_rules": [],
                "detection_source": "Live Windows Rule-Based Risk Engine",
            }

    # --- LOGON_FAILURE: failed login detection & burst aggregation ---
    if category == "LOGON_FAILURE":
        base_score = 15.0
        breakdown = {"failed_login_burst": base_score}
        reasons = ["Failed Windows logon attempt recorded."]

        # Count correlated failed logins within the 5-minute window
        correlated_failures = [
            m for m in correlated_events
            if m.get("event_category") == "LOGON_FAILURE"
        ]
        # Total failures in window = this event (1) + correlated failures
        total_failures = 1 + len(correlated_failures)

        # Correlated successful logins within the same window (e.g. brute force succeeded)
        correlated_successes = [
            m for m in correlated_events
            if m.get("event_category") == "LOGON_SUCCESS"
        ]

        # Evaluate burst thresholds
        if total_failures >= FAILED_LOGIN_BURST_HIGH_COUNT:
            burst_score = 45.0  # 15 base + 45 burst = 60.0 (HIGH)
            breakdown["failed_login_burst_high"] = burst_score
            reasons.append(
                f"Sustained login failure burst: {total_failures} failed attempts "
                f"detected within {int(FAILED_LOGIN_WINDOW.total_seconds() / 60)} minutes."
            )
        elif total_failures >= FAILED_LOGIN_BURST_REPEAT_COUNT:
            burst_score = 20.0  # 15 base + 20 burst = 35.0
            breakdown["failed_login_burst_repeat"] = burst_score
            reasons.append(
                f"Repeated login failures: {total_failures} failed attempts "
                f"detected within {int(FAILED_LOGIN_WINDOW.total_seconds() / 60)} minutes."
            )

        # Failure followed by successful login escalation
        if correlated_successes:
            success_bonus = 15.0
            breakdown["login_success_after_burst"] = success_bonus
            reasons.append(
                f"Successful logon observed following failed login attempts on the same account/host."
            )

        total_score = min(100.0, max(0.0, sum(breakdown.values())))

        if total_score > HIGH_THRESHOLD:
            risk_level = "HIGH"
            priority = "P1"
            status = "FAILED_LOGIN_BURST_HIGH"
            action = (
                "Immediately verify user identity and check for credential stuffing or brute force activity. "
                "Review source IP and initiate account review if necessary."
            )
        elif total_score >= MEDIUM_THRESHOLD:
            risk_level = "MEDIUM"
            priority = "P2"
            status = "FAILED_LOGIN_BURST_MEDIUM"
            action = (
                "Review authentication logs for repeated failure patterns and confirm whether "
                "the user forgot their password or if an unauthorized party attempted logon."
            )
        else:
            risk_level = "LOW"
            priority = "P3"
            status = "FAILED_LOGIN_DETECTED"
            action = "Monitor for subsequent failure attempts. Routine security observation."

        triggered_rules = [
            {"rule": k, "score": v, "description": _rule_description(k)}
            for k, v in breakdown.items()
        ]

        return {
            "assessment_status": status,
            "risk_score": round(total_score, 2),
            "risk_level": risk_level,
            "priority": priority,
            "scoring_reason": " ".join(reasons),
            "recommended_action": action,
            "scoring_breakdown": breakdown,
            "triggered_rules": triggered_rules,
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }

    # --- DEVICE_ACTIVITY: USB & removable device activity ---
    if category == "DEVICE_ACTIVITY":
        # Base score for benign peripheral connection or operation: 15.0 (LOW)
        # Does not assume device connection proves file transfer.
        action = str(extracted_evidence.get("device_action") or "CONNECTED").strip().upper()
        dev_type = str(extracted_evidence.get("device_type") or "USB").strip().upper()
        vendor = extracted_evidence.get("device_vendor") or extracted_evidence.get("device_container_name") or ""
        prod = extracted_evidence.get("device_product") or ""
        dev_desc = f"{vendor} {prod}".strip() or "Removable Device"

        base_score = 15.0
        breakdown = {"device_activity": base_score}
        reasons = [f"Removable device event ({action.lower()}) detected for {dev_desc}."]

        # Whitelist check: known-good devices are scored LOW and do not alert.
        if is_device_whitelisted(extracted_evidence):
            dev_desc = f"{vendor} {prod}".strip() or "Removable Device"
            return {
                "assessment_status": "WHITELISTED",
                "risk_score": 5.0,
                "risk_level": "LOW",
                "priority": "P3",
                "scoring_reason": f"Whitelisted device '{dev_desc}' — known good, no alert generated.",
                "recommended_action": "No action required. Device is on the organizational allow-list.",
                "scoring_breakdown": {"whitelisted_device": 5.0},
                "triggered_rules": [
                    {
                        "rule": "whitelisted_device",
                        "score": 5.0,
                        "description": "Device is on the organizational allow-list; no threat detected.",
                    }
                ],
                "detection_source": "Live Windows Rule-Based Risk Engine",
            }

        # Check if device is a Mass Storage device (USB_STORAGE)
        if dev_type == "USB_STORAGE":
            storage_increment = 5.0  # A connection alone remains below the medium threshold.
            breakdown["usb_storage_device"] = storage_increment
            reasons.append(
                "Device classified as USB mass storage. Note: Storage connection does not prove file transfer."
            )

        # Check for rapid reconnection/removal churn within the 5-minute window
        device_identity = _device_identity(extracted_evidence)
        transition_actions = {"CONNECTED", "DISCONNECTED"}
        related_transitions = [
            match
            for match in correlated_events
            if device_identity
            and match.get("event_category") == "DEVICE_ACTIVITY"
            and match.get("device_identity") == device_identity
            and match.get("device_action") in transition_actions
        ]
        if (
            action in transition_actions
            and len(related_transitions) >= 2
            and any(match["device_action"] != action for match in related_transitions)
        ):
            churn_increment = 10.0
            breakdown["device_frequent_reconnect"] = churn_increment
            reasons.append(
                f"Repeated connect/disconnect transitions for the same identified device "
                f"within {int(CORRELATION_WINDOW.total_seconds() / 60)} minutes."
            )

        total_score = min(100.0, max(0.0, sum(breakdown.values())))

        if total_score > HIGH_THRESHOLD:
            risk_level = "HIGH"
            priority = "P1"
            status = "DEVICE_ACTIVITY_HIGH"
            rec_action = (
                "Review device authorization and cross-reference with file integrity logs on the host. "
                "Verify whether mass data transfers were attempted."
            )
        elif total_score >= MEDIUM_THRESHOLD:
            risk_level = "MEDIUM"
            priority = "P2"
            status = "DEVICE_ACTIVITY_DETECTED"
            rec_action = (
                "Verify device is an authorized business peripheral. Check organizational removable storage policy."
            )
        else:
            risk_level = "LOW"
            priority = "P3"
            status = "DEVICE_ACTIVITY_DETECTED"
            rec_action = "Routine monitoring. Log device identifier and connection timestamp."

        triggered_rules = [
            {"rule": k, "score": v, "description": _rule_description(k)}
            for k, v in breakdown.items()
        ]

        return {
            "assessment_status": status,
            "risk_score": round(total_score, 2),
            "risk_level": risk_level,
            "priority": priority,
            "scoring_reason": " ".join(reasons),
            "recommended_action": rec_action,
            "scoring_breakdown": breakdown,
            "triggered_rules": triggered_rules,
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }

    # --- FILE_ACTIVITY: bulk file operations & removable transfer ---
    if category == "FILE_ACTIVITY":
        op = extracted_evidence.get("file_operation") or "ACCESSED"
        is_browser_download = extracted_evidence.get("is_browser_download", False)
        is_download = _is_file_download(extracted_evidence)
        is_removable = extracted_evidence.get("is_removable_drive", False)
        path = extracted_evidence.get("file_path") or "Unknown file"

        base_score = 10.0
        breakdown = {"file_activity": base_score}
        reasons = [f"File {op.lower()} recorded: {path}."]

        # 1. Confirmed downloads remain low during work hours and escalate outside them.
        if is_download:
            download_rule = "browser_download" if is_browser_download else "file_download"
            breakdown[download_rule] = 5.0
            if is_browser_download:
                reasons.append("File write was identified in a browser download directory.")
            else:
                reasons.append("Incoming file download or write activity was identified.")

            local_time = _event_time_ist(event.get("event_timestamp"))
            if local_time and local_time >= time(23, 0):
                breakdown["late_night_file_download"] = 55.0
                reasons.append("File download occurred at or after 23:00 IST.")
            elif local_time and (
                local_time < NORMAL_LOGIN_START or local_time > NORMAL_LOGIN_END
            ):
                breakdown["after_hours_file_download"] = 20.0
                reasons.append("File download occurred outside the 09:00–18:00 IST work window.")

        # 2. Removable drive target (potential data exfiltration)
        if is_removable:
            breakdown["removable_drive_transfer"] = 20.0
            reasons.append("Target path is on a removable storage volume.")

        # 3. Correlated file operations within window
        correlated_file_events = [
            m for m in correlated_events
            if m.get("event_category") == "FILE_ACTIVITY"
        ]
        file_activity_records = [
            {"event_id": event.get("event_id"), **extracted_evidence},
            *correlated_file_events,
        ]
        created_identities = _file_operation_identities(
            file_activity_records,
            {"CREATED"},
        )
        write_identities = _file_operation_identities(
            file_activity_records,
            {"COPIED", "MODIFIED"},
        )
        download_identities = set()
        if is_download:
            current_path = str(extracted_evidence.get("file_path") or "").strip().casefold()
            download_identities.add(
                ("path", current_path)
                if current_path
                else ("event", event.get("event_id"))
            )
        for match in correlated_file_events:
            if not _is_file_download(match):
                continue
            match_path = str(match.get("file_path") or "").strip().casefold()
            download_identities.add(
                ("path", match_path)
                if match_path
                else ("event", match.get("event_id"))
            )

        if is_download and len(download_identities) >= FILE_DOWNLOAD_BURST_COUNT:
            download_count = len(download_identities)
            breakdown["bulk_file_download"] = 20.0
            reasons.append(
                f"High-volume file download burst: {download_count} downloads "
                f"within {int(FILE_ACTIVITY_WINDOW.total_seconds() / 60)} minutes."
            )
        elif op == "CREATED" and len(created_identities) >= FILE_CREATION_BURST_COUNT:
            breakdown["bulk_file_creation"] = 20.0
            reasons.append(
                f"High-volume file creation burst: {len(created_identities)} files created "
                f"within {int(FILE_ACTIVITY_WINDOW.total_seconds() / 60)} minutes."
            )
        elif op in ("COPIED", "MODIFIED") and len(write_identities) >= FILE_COPY_BURST_COUNT:
            breakdown["bulk_file_copy"] = 25.0
            reasons.append(
                f"High-volume file write/copy burst: {len(write_identities)} distinct files "
                f"within {int(FILE_ACTIVITY_WINDOW.total_seconds() / 60)} minutes."
            )

        # 4. Correlation with active USB storage connection within window
        correlated_usb_devices = [
            m for m in correlated_events
            if m.get("event_category") == "DEVICE_ACTIVITY"
        ]
        if correlated_usb_devices and is_removable:
            breakdown["usb_file_transfer_correlated"] = 15.0
            reasons.append(
                "File write operation directly correlated with active removable device connection."
            )

        total_score = min(100.0, max(0.0, sum(breakdown.values())))

        if total_score > HIGH_THRESHOLD:
            risk_level = "HIGH"
            priority = "P1"
            status = "BULK_FILE_EXFILTRATION_HIGH"
            rec_action = (
                "Immediately inspect destination volume and host file transfer logs. "
                "Confirm whether sensitive intellectual property or bulk data was copied to removable storage."
            )
        elif total_score >= MEDIUM_THRESHOLD:
            risk_level = "MEDIUM"
            priority = "P2"
            status = "FILE_ACTIVITY_SUSPICIOUS"
            rec_action = (
                "Review user activity and confirm if bulk file copy or download was business-authorized."
            )
        else:
            risk_level = "LOW"
            priority = "P3"
            status = "FILE_ACTIVITY_ROUTINE"
            rec_action = "Routine monitoring. Log file access operation."

        triggered_rules = [
            {"rule": k, "score": v, "description": _rule_description(k)}
            for k, v in breakdown.items()
        ]

        return {
            "assessment_status": status,
            "risk_score": round(total_score, 2),
            "risk_level": risk_level,
            "priority": priority,
            "scoring_reason": " ".join(reasons),
            "recommended_action": rec_action,
            "scoring_breakdown": breakdown,
            "triggered_rules": triggered_rules,
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }

    # Base score for a service lifecycle event.
    base_score = 15.0
    breakdown = {"base_lifecycle_signal": base_score}
    reasons = [
        f"Windows {category.replace('_', ' ').lower()} event detected."
    ]

    # Whitelist check: known-good services are scored LOW and do not alert.
    service_name = extracted_evidence.get("service_name", "")
    if is_service_whitelisted(service_name):
        return {
            "assessment_status": "WHITELISTED",
            "risk_score": 5.0,
            "risk_level": "LOW",
            "priority": "P3",
            "scoring_reason": f"Whitelisted service '{service_name}' — known good, no alert generated.",
            "recommended_action": "No action required. Service is on the organizational allow-list.",
            "scoring_breakdown": {"whitelisted_service": 5.0},
            "triggered_rules": [
                {
                    "rule": "whitelisted_service",
                    "score": 5.0,
                    "description": "Service is on the organizational allow-list; no threat detected.",
                }
            ],
            "detection_source": "Live Windows Rule-Based Risk Engine",
        }
    # Correlation component.
    if correlated_events:
        breakdown["correlated_lifecycle_modification"] = 15.0
        reasons.append(
            f"Correlated with {len(correlated_events)} related service "
            "event(s) on the same host within five minutes."
        )

    # Service executable path inspection.
    service_file = extracted_evidence.get("service_file_name", "")
    path_increment, path_reasons = evaluate_path_suspiciousness(service_file)

    if path_increment > 0:
        breakdown["suspicious_service_path"] = path_increment
        reasons.extend(path_reasons)

    # Service account inspection.
    service_account = extracted_evidence.get("service_account", "")
    standard_accounts = {
        "localsystem",
        "localservice",
        "networkservice",
    }

    if service_account and service_account.casefold() not in standard_accounts:
        breakdown["non_system_service_account"] = 15.0
        reasons.append(
            f"Service configured under user account: {service_account}."
        )

    # Automatic start can provide persistence.
    start_type = (
        extracted_evidence.get("service_start_type")
        or extracted_evidence.get("new_start_type", "")
    )

    if "auto start" in str(start_type).casefold():
        breakdown["auto_start_persistence"] = 10.0
        reasons.append(
            "Service configured for automatic persistence (auto start)."
        )

    # Clamp score to [0, 100].
    total_score = min(100.0, max(0.0, sum(breakdown.values())))

    if total_score > HIGH_THRESHOLD:
        risk_level = "HIGH"
        priority = "P1"
        status = "HIGH_RISK_PERSISTENCE"
        action = (
            "Immediately investigate the host, verify service binary "
            "integrity, and check process execution history. Isolate the "
            "host only after validating the incident and following "
            "the organization's response procedure."
        )
    elif total_score >= MEDIUM_THRESHOLD:
        risk_level = "MEDIUM"
        priority = "P2"
        status = (
            "CORRELATED_REVIEW"
            if correlated_events
            else "REQUIRES_REVIEW"
        )
        action = (
            "Review service installation details and confirm that the "
            "software vendor and service account are authorized."
        )
    else:
        risk_level = "LOW"
        priority = "P3"
        status = "ROUTINE_MONITORING"
        action = "Continue routine security monitoring."

    # Build triggered_rules list for attribution
    triggered_rules = [
        {"rule": k, "score": v, "description": _rule_description(k)}
        for k, v in breakdown.items()
    ]

    return {
        "assessment_status": status,
        "risk_score": round(total_score, 2),
        "risk_level": risk_level,
        "priority": priority,
        "scoring_reason": " ".join(reasons),
        "recommended_action": action,
        "scoring_breakdown": breakdown,
        "triggered_rules": triggered_rules,
        "detection_source": "Live Windows Rule-Based Risk Engine",
    }


# --------------------------------------------------
# ASSESSMENT PERSISTENCE
# --------------------------------------------------

def persist_assessments(conn, assessed_results):
    """
    Save the latest assessment for every examined event.

    The live_event_assessments table must exist, with a UNIQUE constraint
    on event_id. Reassessment updates the existing row for that event.
    """

    saved_count = 0

    for item in assessed_results:
        event = item["event"]
        evidence = item["extracted_evidence"]
        matches = item["correlated_events"]
        assessment = item["assessment"]

        correlated_events = [
            {
                "event_id": match["event_id"],
                "event_code": str(match["event_code"]),
                "event_timestamp": (
                    match["event_timestamp"].isoformat()
                    if hasattr(match["event_timestamp"], "isoformat")
                    else str(match["event_timestamp"])
                ),
            }
            for match in matches
        ]

        conn.execute(
            """
            INSERT INTO live_event_assessments (
                event_id,
                assessment_status,
                risk_score,
                risk_level,
                priority,
                scoring_reason,
                recommended_action,
                scoring_breakdown,
                extracted_evidence,
                correlated_events,
                scoring_mode,
                assessed_at
            )
            VALUES (
                %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, NOW()
            )
            ON CONFLICT (event_id)
            DO UPDATE SET
                assessment_status = EXCLUDED.assessment_status,
                risk_score = EXCLUDED.risk_score,
                risk_level = EXCLUDED.risk_level,
                priority = EXCLUDED.priority,
                scoring_reason = EXCLUDED.scoring_reason,
                recommended_action = EXCLUDED.recommended_action,
                scoring_breakdown = EXCLUDED.scoring_breakdown,
                extracted_evidence = EXCLUDED.extracted_evidence,
                correlated_events = EXCLUDED.correlated_events,
                scoring_mode = EXCLUDED.scoring_mode,
                assessed_at = NOW()
            """,
            (
                event["event_id"],
                assessment["assessment_status"],
                assessment.get("risk_score"),
                assessment.get("risk_level"),
                assessment.get("priority"),
                assessment.get("scoring_reason"),
                assessment.get("recommended_action"),
                Jsonb(assessment.get("scoring_breakdown", {})),
                Jsonb(evidence),
                Jsonb(correlated_events),
                "LIVE_WINDOWS_SERVICE_RULE",
            ),
        )

        saved_count += 1

    conn.commit()
    return saved_count


# --------------------------------------------------
# ALERT PERSISTENCE
# --------------------------------------------------

def persist_alerts(conn, assessed_results):
    """
    Persist MEDIUM and HIGH assessments as security alerts.

    Existing alerts for the same event_id are not duplicated.
    """

    inserted_count = 0
    duplicate_count = 0

    for item in assessed_results:
        event = item["event"]
        evidence = item["extracted_evidence"]
        matches = item["correlated_events"]
        assessment = item["assessment"]

        if assessment.get("risk_level") not in ("HIGH", "MEDIUM"):
            continue

        event_id = event["event_id"]

        existing = conn.execute(
            "SELECT alert_id FROM security_alerts WHERE event_id = %s",
            (event_id,),
        ).fetchone()

        if existing:
            duplicate_count += 1
            continue

        agent_evidence = {
            "source_event_code": str(event["event_code"]),
            "event_category": event["event_category"],
            "signal_status": event["signal_status"],
            "extracted_evidence": evidence,
            "correlated_events": [
                {
                    "event_id": match["event_id"],
                    "event_code": match["event_code"],
                    "event_timestamp": (
                        match["event_timestamp"].isoformat()
                        if hasattr(match["event_timestamp"], "isoformat")
                        else str(match["event_timestamp"])
                    ),
                }
                for match in matches
            ],
            "scoring_breakdown": assessment.get(
                "scoring_breakdown", {}
            ),
            "triggered_rules": assessment.get(
                "triggered_rules", []
            ),
            "detection_source": assessment.get(
                "detection_source", "Live Windows Rule-Based Risk Engine"
            ),
            "scoring_mode": "LIVE_WINDOWS_SERVICE_RULE",
            "multimodal_cert_agents": (
                "UNAVAILABLE_FOR_WINDOWS_SYSTEM_LOG"
            ),
        }

        conn.execute(
            """
            INSERT INTO security_alerts (
                event_id,
                user_name,
                detected_at,
                risk_score,
                risk_level,
                priority,
                explanation,
                recommended_action,
                agent_evidence,
                status
            )
            VALUES (%s, %s, NOW(), %s, %s, %s, %s, %s, %s, 'OPEN')
            """,
            (
                event_id,
                event.get("user_name") or "SYSTEM",
                assessment["risk_score"],
                assessment["risk_level"],
                assessment["priority"],
                assessment["scoring_reason"],
                assessment["recommended_action"],
                Jsonb(agent_evidence),
            ),
        )

        inserted_count += 1

    conn.commit()
    return inserted_count, duplicate_count


# --------------------------------------------------
# MAIN ASSESSMENT RUNNER
# --------------------------------------------------

def run_assessment(persist=False, limit=BATCH_SIZE, oldest_first=False):
    """
    Run live Windows event assessment.

    persist=False:
        Read-only inspection; no assessment or alert rows are written.

    persist=True:
        Save every assessment and create MEDIUM/HIGH alerts.
    """

    with psycopg.connect(
        **DB_CONFIG,
        row_factory=dict_row,
    ) as conn:
        events = fetch_processed_events(
            conn,
            limit=limit,
            oldest_first=oldest_first,
        )
        results = correlate_events(events)

        scored_results = []

        high_count = 0
        med_count = 0
        low_count = 0
        not_assessed_count = 0
        correlation_count = 0

        for item in results:
            event = item["event"]
            matches = item["correlated_events"]
            evidence = item["extracted_evidence"]

            assessment = score_event(event, matches, evidence)
            item["assessment"] = assessment
            scored_results.append(item)

            level = assessment.get("risk_level")

            if level == "HIGH":
                high_count += 1
            elif level == "MEDIUM":
                med_count += 1
            elif level == "LOW":
                low_count += 1
            else:
                not_assessed_count += 1

            if matches:
                correlation_count += 1

        persisted = 0
        duplicates = 0
        assessments_saved = 0

        if persist:
            assessments_saved = persist_assessments(
                conn,
                scored_results,
            )

            persisted, duplicates = persist_alerts(
                conn,
                scored_results,
            )

    return {
        "events_examined": len(events),
        "high_risk_count": high_count,
        "medium_risk_count": med_count,
        "low_risk_count": low_count,
        "not_assessed_count": not_assessed_count,
        "events_with_correlation": correlation_count,
        "assessments_saved": assessments_saved,
        "alerts_persisted": persisted,
        "duplicates_skipped": duplicates,
        "scored_results": scored_results,
    }


# --------------------------------------------------
# COMMAND-LINE RUNNER
# --------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Live Risk Engine for Windows System Events"
    )

    parser.add_argument(
        "--persist",
        action="store_true",
        help="Persist assessments and generated alerts to PostgreSQL",
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=BATCH_SIZE,
        help="Number of processed events to inspect",
    )

    args = parser.parse_args()

    mode_label = (
        "PERSISTENCE ENABLED"
        if args.persist
        else "READ-ONLY INSPECTION"
    )

    print("=" * 60)
    print(f"LIVE RISK ASSESSMENT - {mode_label}")
    print("=" * 60)

    summary = run_assessment(
        persist=args.persist,
        limit=args.limit,
    )

    for item in summary["scored_results"][:15]:
        event = item["event"]
        assessment = item["assessment"]

        print(
            f"\nEvent {event['event_id']} | "
            f"Code {event['event_code']} | "
            f"{event['event_category']} | "
            f"Level: {assessment['risk_level']} | "
            f"Score: {assessment['risk_score']}"
        )

        print(f"Reason: {assessment['scoring_reason']}")

        if assessment.get("scoring_breakdown"):
            print(
                f"Breakdown: {assessment['scoring_breakdown']}"
            )

    print("\n" + "=" * 60)
    print("ASSESSMENT SUMMARY")
    print("=" * 60)
    print(f"Events examined: {summary['events_examined']}")
    print(f"HIGH risk events: {summary['high_risk_count']}")
    print(f"MEDIUM risk events: {summary['medium_risk_count']}")
    print(f"LOW risk events: {summary['low_risk_count']}")
    print(f"Not assessed: {summary['not_assessed_count']}")
    print(
        "Events with correlated evidence: "
        f"{summary['events_with_correlation']}"
    )
    print(f"Event assessments saved: {summary['assessments_saved']}")
    print(
        "Numeric risk scores assigned: "
        f"{summary['high_risk_count'] + summary['medium_risk_count'] + summary['low_risk_count']}"
    )
    print(f"Security alerts created: {summary['alerts_persisted']}")
    print(f"Duplicate alerts skipped: {summary['duplicates_skipped']}")


if __name__ == "__main__":
    main()
