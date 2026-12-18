"""Read-only retrieval of historical CERT agent findings for a verified user ID."""

import logging
from functools import lru_cache
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "data" / "outputs"
FINDING_LIMIT = 10
LOGGER = logging.getLogger(__name__)

AGENT_OUTPUTS = {
    "rule": {
        "filename": "final_rule_agent_xgb_results.parquet",
        "score": "final_rule_score",
        "status": "final_threat_level",
        "finding_flag": "final_rule_triggered",
        "evidence": ("triggered_rules",),
    },
    "login": {
        "filename": "login_agent_results.parquet",
        "score": "login_agent_score",
        "status": "login_agent_status",
        "evidence": ("login_evidence_count", "login_explanation"),
    },
    "file": {
        "filename": "file_agent_v2_results.parquet",
        "score": "file_agent_score",
        "status": "file_agent_status",
        "evidence": ("file_evidence_count", "file_explanation"),
    },
    "device": {
        "filename": "device_agent_results.parquet",
        "score": "device_agent_score",
        "status": "device_agent_status",
        "evidence": ("device_evidence_count", "device_explanation"),
    },
    "network": {
        "filename": "network_agent_v2_results.parquet",
        "score": "network_v2_score",
        "status": "network_v2_status",
        "evidence": (
            "network_v2_evidence_count",
            "v2_web_anomaly",
            "v2_strong_web_anomaly",
            "v2_high_web_activity",
            "v2_network_intensity",
            "v2_url_diversity",
            "v2_domain_diversity",
            "v2_persistent_activity",
            "v2_strong_persistent_activity",
            "v2_persistent_activity_14d",
            "v2_current_past_agreement",
            "v2_strong_persistence_agreement",
            "v2_personal_web_increase",
            "v2_strong_personal_web_increase",
            "v2_personal_diversity_change",
            "v2_temporal_change",
            "v2_strong_temporal_change",
            "v2_behavior_change_agreement",
        ),
    },
}


@lru_cache(maxsize=len(AGENT_OUTPUTS) + 2)
def _read_agent_output(path: str, columns: tuple, modified_ns: int) -> pd.DataFrame:
    del modified_ns
    return pd.read_parquet(path, columns=list(columns))


@lru_cache(maxsize=2)
def _read_optional_output(path: str, columns: tuple, modified_ns: int) -> pd.DataFrame:
    del modified_ns
    return pd.read_parquet(path, columns=list(columns))


def _load_risk_engine_context(
    cert_user_id: str,
    output_dir: Path,
) -> dict[str, dict]:
    """Load verified user-day risk_level and alert_priority from risk_engine_results.parquet."""
    path = output_dir / "risk_engine_results.parquet"
    if not path.is_file():
        return {}
    try:
        frame = _read_optional_output(
            str(path),
            ("user", "day", "risk_level", "alert_priority"),
            path.stat().st_mtime_ns,
        )
        user_keys = frame["user"].astype("string").str.strip().str.upper()
        rows = frame.loc[user_keys.eq(cert_user_id.strip().upper())].copy()
        if rows.empty:
            return {}
        rows["day"] = pd.to_datetime(rows["day"], errors="coerce")
        rows = rows.dropna(subset=["day"])
        return {
            row["day"].date().isoformat(): {
                "risk_level": _json_value(row["risk_level"]),
                "priority": _json_value(row["alert_priority"]),
            }
            for _, row in rows.iterrows()
        }
    except Exception:
        LOGGER.exception("Could not read optional risk_engine_results.parquet context.")
        return {}


def _network_finding_description(row: pd.Series) -> str:
    """Build a factual description from active Network Agent V2 indicators."""
    active_flags = [
        col.removeprefix("v2_").replace("_", " ")
        for col in AGENT_OUTPUTS["network"]["evidence"]
        if col.startswith("v2_") and bool(_json_value(row.get(col)))
    ]
    count = _json_value(row.get("network_v2_evidence_count"))
    if active_flags:
        prefix = f"Active indicators ({count if count is not None else len(active_flags)}): "
        return prefix + ", ".join(active_flags)
    if count is not None:
        return f"Network V2 recorded {count} evidence signal(s)."
    return "Network V2 finding recorded."


def _empty_result(key: str, status: str, reason: str) -> dict:
    filename = AGENT_OUTPUTS[key]["filename"]
    return {
        "classification": "HISTORICAL CERT DATA",
        "status": status,
        "source": f"CMU CERT output: {filename}",
        "finding_count": None,
        "record_count": None,
        "date_range": None,
        "findings": [],
        "reason": reason,
    }


def _json_value(value):
    if value is None or pd.isna(value):
        return None
    if hasattr(value, "item"):
        return value.item()
    return value


def _is_finding(key: str, rows: pd.DataFrame) -> pd.Series:
    spec = AGENT_OUTPUTS[key]
    if key == "rule":
        return rows[spec["finding_flag"]].eq(True)
    status = rows[spec["status"]].fillna("").astype("string").str.upper()
    return status.ne("") & ~status.str.startswith("NO_")


def _historical_agent_result(
    key: str,
    cert_user_id: str,
    output_dir: Path,
) -> dict:
    spec = AGENT_OUTPUTS[key]
    path = output_dir / spec["filename"]
    columns = tuple(dict.fromkeys(
        ["user", "day", spec["score"], spec["status"], *spec["evidence"]]
        + ([spec["finding_flag"]] if key == "rule" else [])
    ))

    try:
        modified_ns = path.stat().st_mtime_ns
        frame = _read_agent_output(str(path), columns, modified_ns)
        missing_columns = set(columns) - set(frame.columns)
        if missing_columns:
            raise ValueError(f"Missing columns: {', '.join(sorted(missing_columns))}")
        user_keys = frame["user"].astype("string").str.strip().str.upper()
        rows = frame.loc[user_keys.eq(cert_user_id.strip().upper())].copy()
        if rows.empty:
            return _empty_result(
                key,
                "NO MATCHING USER",
                f"CERT user ID {cert_user_id!r} has no rows in this agent output.",
            )
        if rows["day"].isna().any():
            raise ValueError("Matched records contain missing day values.")
        if rows.duplicated(["user", "day"]).any():
            raise ValueError("Matched records contain duplicate user/day keys.")

        rows["day"] = pd.to_datetime(rows["day"], errors="coerce")
        if rows["day"].isna().any():
            raise ValueError("Matched records contain invalid day values.")

        matched = rows.loc[_is_finding(key, rows)].copy()
        matched = matched.sort_values(
            ["day", spec["score"]],
            ascending=[False, False],
            kind="stable",
        )
        risk_context = _load_risk_engine_context(cert_user_id, output_dir) if not matched.empty else {}
        findings = []
        for _, row in matched.head(FINDING_LIMIT).iterrows():
            day_str = row["day"].date().isoformat()
            evidence = {
                column: _json_value(row[column])
                for column in spec["evidence"]
                if _json_value(row[column]) is not None
            }
            if key == "network":
                description = _network_finding_description(row)
            elif key == "rule":
                description = _json_value(row.get("triggered_rules"))
            else:
                description = _json_value(row.get(f"{key}_explanation"))
            day_risk = risk_context.get(day_str, {})
            finding = {
                "date": day_str,
                "score": _json_value(row[spec["score"]]),
                "status": _json_value(row[spec["status"]]),
                "prediction": (
                    _json_value(row[spec["finding_flag"]])
                    if key == "rule"
                    else None
                ),
                "description": description,
                "evidence": evidence,
            }
            if day_risk.get("risk_level") is not None:
                finding["risk_level"] = day_risk["risk_level"]
            if day_risk.get("priority") is not None:
                finding["priority"] = day_risk["priority"]
            findings.append(finding)

        finding_count = int(_is_finding(key, rows).sum())
        return {
            "classification": "HISTORICAL CERT DATA",
            "status": "HISTORICAL ONLY" if finding_count else "NO RESULTS",
            "source": f"CMU CERT output: {spec['filename']}",
            "finding_count": finding_count,
            "record_count": len(rows),
            "date_range": {
                "start": rows["day"].min().date().isoformat(),
                "end": rows["day"].max().date().isoformat(),
            },
            "findings": findings,
            "shown_findings": len(findings),
            "reason": (
                "Historical findings are shown separately; no live Windows "
                "agent output is implied."
                if finding_count
                else "The mapped user has historical user-day records, but this agent recorded no findings."
            ),
        }
    except FileNotFoundError:
        LOGGER.error("Historical agent output is missing: %s", path)
        return _empty_result(
            key,
            "PROCESSING ERROR",
            f"Expected historical output {spec['filename']} is missing.",
        )
    except (ImportError, OSError, ValueError, KeyError) as exc:
        LOGGER.exception("Could not read historical %s agent output.", key)
        return _empty_result(
            key,
            "PROCESSING ERROR",
            f"Could not retrieve this output: {type(exc).__name__}.",
        )


def get_historical_risk_profile(
    cert_user_id: str | None,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> dict:
    """Return historical Supervisor + Risk Engine summary, distribution, and 30-day trend for a mapped CERT user."""
    if not cert_user_id or not cert_user_id.strip():
        return {
            "available": False,
            "status": "NO_MATCHING_USER",
            "reason": "No explicit CERT user mapping is configured.",
        }

    supervisor_path = Path(output_dir) / "supervisor_agent_results.parquet"
    if not supervisor_path.is_file():
        return {
            "available": False,
            "status": "PROCESSING_ERROR",
            "reason": "Supervisor Agent output file is unavailable.",
        }

    try:
        frame = _read_optional_output(
            str(supervisor_path),
            (
                "user",
                "day",
                "existing_agent_score",
                "ml_model_score",
                "ml_models_available",
                "scoring_mode",
                "supervisor_risk_score",
                "supervisor_threat_level",
                "supervisor_prediction",
            ),
            supervisor_path.stat().st_mtime_ns,
        )
        keys = frame["user"].astype("string").str.strip().str.upper()
        rows = frame.loc[keys.eq(cert_user_id.strip().upper())].copy()
        if rows.empty:
            return {
                "available": False,
                "status": "NO_MATCHING_USER",
                "reason": f"CERT user ID {cert_user_id!r} has no historical Supervisor rows.",
            }
        rows["day"] = pd.to_datetime(rows["day"], errors="coerce")
        rows = rows.dropna(subset=["day"]).sort_values(["day"], ascending=True)
        latest = rows.iloc[-1]
        latest_day = latest["day"].date().isoformat()
        risk_context = _load_risk_engine_context(cert_user_id, Path(output_dir))
        latest_risk = risk_context.get(latest_day, {})

        dist_counts = rows["supervisor_threat_level"].astype(str).str.upper().value_counts().to_dict()
        risk_distribution = {
            level: int(dist_counts.get(level, 0))
            for level in ("HIGH", "MEDIUM", "LOW")
        }

        recent_rows = rows.tail(30)
        trend = [
            {
                "date": r["day"].date().isoformat(),
                "score": round(float(r["supervisor_risk_score"]), 2),
                "threat_level": str(r["supervisor_threat_level"]),
                "alert_count": 1 if str(r["supervisor_threat_level"]).upper() in ("HIGH", "MEDIUM") else 0,
            }
            for _, r in recent_rows.iterrows()
        ]

        return {
            "available": True,
            "classification": "HISTORICAL CERT DATA",
            "source": "Historical CERT Supervisor & Risk Engine (CMU CERT r4.1)",
            "record_count": int(len(rows)),
            "date_range": {
                "start": rows["day"].min().date().isoformat(),
                "end": rows["day"].max().date().isoformat(),
            },
            "latest": {
                "date": latest_day,
                "score": round(float(latest["supervisor_risk_score"]), 2),
                "threat_level": str(latest["supervisor_threat_level"]),
                "risk_level": latest_risk.get("risk_level") or str(latest["supervisor_threat_level"]),
                "priority": latest_risk.get("priority"),
                "scoring_mode": str(latest["scoring_mode"]),
                "ml_models_available": int(latest["ml_models_available"]),
                "existing_agent_score": _json_value(latest.get("existing_agent_score")),
                "ml_model_score": _json_value(latest.get("ml_model_score")),
            },
            "max_score": round(float(rows["supervisor_risk_score"].max()), 2),
            "mean_score": round(float(rows["supervisor_risk_score"].mean()), 2),
            "risk_distribution": risk_distribution,
            "risk_trend": trend,
        }
    except Exception as exc:
        LOGGER.exception("Could not read historical risk profile.")
        return {
            "available": False,
            "status": "PROCESSING_ERROR",
            "reason": f"Historical risk profile could not be read: {type(exc).__name__}.",
        }


def get_historical_agent_findings(
    cert_user_id: str | None,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> dict:
    """Return each historical agent's results for an explicitly mapped CERT ID."""
    if not cert_user_id or not cert_user_id.strip():
        return {
            key: _empty_result(
                key,
                "NO MATCHING USER",
                "No explicit cert_user_id is configured for this employee; a Windows account or employee ID is not used as a CERT mapping.",
            )
            for key in AGENT_OUTPUTS
        }

    return {
        key: _historical_agent_result(key, cert_user_id, Path(output_dir))
        for key in AGENT_OUTPUTS
    }
