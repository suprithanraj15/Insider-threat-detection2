"""
Stage 1 Live Multi-Agent Domain Integration & Compatible Supervisor Fusion.

Connects real-time PostgreSQL Windows user-day aggregates to:
1. Reused domain-agent rule logic:
   - Login Agent (src/login_agent/login_agent.py)
   - File Agent V2 (src/file_agent/file_agent_v2.py)
   - Device Agent (src/device_agent/device_agent.py)
   - Network Agent V2 compatibility check (src/network_agent/network_agent_v2.py)
2. Existing Live Windows Rule-Based Risk Engine assessments (live_event_assessments)
3. Existing Supervisor weights and Risk Engine thresholds (25 / 60, P1 / P2 / P3)

Strict guarantees:
- Does NOT retrain, serialize, or claim trained ML models (XGBoost/IF/RF/LSTM) ran live.
- Does NOT double-count live_risk_engine and extracted rule_agent_final logic.
- Does NOT replace unavailable email/HTTP URL/domain features with zeros.
- Excludes unavailable agents (e.g. Network Agent) from weighted fusion rather than
  treating them as zero risk.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pandas as pd

from src.device_agent.device_agent import score_device_features
from src.file_agent.file_agent_v2 import score_file_features
from src.integration.risk_engine import (
    HIGH_THRESHOLD,
    MEDIUM_THRESHOLD,
    assign_priority,
    assign_risk_level,
)
from src.live_processor.live_feature_aggregator import (
    UNAVAILABLE_LIVE_FEATURES,
    aggregate_live_user_day_features,
    load_live_user_events,
    load_unattributed_network_summary,
)
from src.login_agent.login_agent import CERT_LOGIN_MAX_SCORE, score_login_features
from src.network_agent.network_agent_v2 import check_live_network_compatibility

SUPERVISOR_LIVE_AGENT_WEIGHTS = {
    "rule": 0.40,
    "login": 0.15,
    "file": 0.15,
    "device": 0.15,
    "network": 0.15,
}

FINDING_LIMIT = 10


def _clean_float(val: Any) -> float | None:
    if val is None or pd.isna(val):
        return None
    return round(float(val), 2)


def _domain_finding_entry(row: pd.Series, domain: str) -> dict:
    score_col = {
        "login": "login_agent_score",
        "file": "file_agent_score",
        "device": "device_agent_score",
    }[domain]
    status_col = {
        "login": "login_agent_status",
        "file": "file_agent_status",
        "device": "device_agent_status",
    }[domain]
    expl_col = {
        "login": "login_explanation",
        "file": "file_explanation",
        "device": "device_explanation",
    }[domain]
    count_col = {
        "login": "login_evidence_count",
        "file": "file_evidence_count",
        "device": "device_evidence_count",
    }[domain]

    score_val = float(row[score_col])
    risk_level = assign_risk_level(score_val)
    priority = assign_priority(risk_level)

    if domain == "login":
        evidence = {
            "logon_events": int(row["logon_events"]),
            "logon_logins": int(row["logon_logins"]),
            "logon_failures": int(row["logon_failures"]),
            "after_hours_logons": int(row["after_hours_logons"]),
            "weekend_logons": int(row["weekend_logons"]),
            "unique_logon_pcs": int(row["unique_logon_pcs"]),
            "after_hours_logon_ratio": _clean_float(row.get("after_hours_logon_ratio")),
            "logon_events_prev7_mean": _clean_float(row.get("logon_events_prev7_mean")),
            "logon_events_change_7d": _clean_float(row.get("logon_events_change_7d")),
            "logon_events_clean_zscore": _clean_float(row.get("logon_events_clean_zscore")),
            "baseline_status": row.get("login_baseline_status"),
            "login_evidence_count": int(row[count_col]),
            "logon_logoffs": None,
        }
    elif domain == "file":
        evidence = {
            "file_events": int(row["file_events"]),
            "file_pc_count": int(row["file_pc_count"]),
            "unique_files": int(row["unique_files"]),
            "unique_file_extensions": int(row["unique_file_extensions"]),
            "executable_files": int(row["executable_files"]),
            "archive_files": int(row["archive_files"]),
            "file_events_prev7_mean": _clean_float(row.get("file_events_prev7_mean")),
            "file_events_change_7d": _clean_float(row.get("file_events_change_7d")),
            "file_events_clean_zscore": _clean_float(row.get("file_events_clean_zscore")),
            "baseline_status": row.get("file_baseline_status"),
            "file_evidence_count": int(row[count_col]),
        }
    else:
        evidence = {
            "device_events": int(row["device_events"]),
            "device_pc_count": int(row["device_pc_count"]),
            "device_connects": int(row["device_connects"]),
            "device_disconnects": int(row["device_disconnects"]),
            "connect_disconnect_ratio": _clean_float(row.get("connect_disconnect_ratio")),
            "device_events_prev7_mean": _clean_float(row.get("device_events_prev7_mean")),
            "device_events_change_7d": _clean_float(row.get("device_events_change_7d")),
            "device_events_clean_zscore": _clean_float(row.get("device_events_clean_zscore")),
            "baseline_status": row.get("device_baseline_status"),
            "device_evidence_count": int(row[count_col]),
        }

    return {
        "date": str(row["day_str"]),
        "score": round(score_val, 2),
        "status": str(row[status_col]),
        "risk_level": risk_level,
        "priority": priority,
        "description": str(row[expl_col]),
        "evidence": evidence,
        "scoring_method": "reused_domain_agent_rule_logic",
    }


def evaluate_live_domain_agents(
    features_df: pd.DataFrame,
    daily_live_rule_scores: dict[str, dict] | None = None,
    unattributed_network: dict | None = None,
    window_days: int = 30,
) -> dict:
    """
    Score aggregated live Windows user-day features using reused domain-agent
    rule logic and combine compatible active scores using Supervisor weights.
    """
    daily_live_rule_scores = daily_live_rule_scores or {}
    unattributed_network = unattributed_network or {}

    if features_df is None or features_df.empty:
        return {
            "available": False,
            "domain_sources": {},
            "live_supervisor_assessment": {
                "available": False,
                "status": "NO_LIVE_EVENTS",
                "reason": "No attributed live Windows events exist for this employee.",
                "model_inference_status": "NOT_AVAILABLE_LIVE",
            },
        }

    scored = score_login_features(
        features_df,
        max_score=CERT_LOGIN_MAX_SCORE,
        fillna_zero=False,
    )
    scored = score_file_features(scored, fillna_zero=False)
    scored = score_device_features(scored, fillna_zero=False)

    # Limit displayed findings/summaries to most recent `window_days` IST days
    scored = scored.sort_values("day", ascending=True).reset_index(drop=True)
    latest_day = scored["day"].max()
    cutoff = latest_day - pd.Timedelta(days=max(0, window_days - 1))
    window_df = scored.loc[scored["day"] >= cutoff].copy()

    domain_specs = {
        "login": {
            "label": "Login Agent",
            "module": "src/login_agent/login_agent.py (reused rule logic; no ML model)",
            "count_col": "logon_events",
            "score_col": "login_agent_score",
            "status_col": "login_agent_status",
            "no_evidence": "NO_LOGIN_EVIDENCE",
        },
        "file": {
            "label": "File Agent V2",
            "module": "src/file_agent/file_agent_v2.py (reused rule logic; no ML model)",
            "count_col": "file_events",
            "score_col": "file_agent_score",
            "status_col": "file_agent_status",
            "no_evidence": "NO_FILE_EVIDENCE",
        },
        "device": {
            "label": "Device Agent",
            "module": "src/device_agent/device_agent.py (reused rule logic; no ML model)",
            "count_col": "device_events",
            "score_col": "device_agent_score",
            "status_col": "device_agent_status",
            "no_evidence": "NO_DEVICE_EVIDENCE",
        },
    }

    domain_sources: dict[str, dict] = {}

    for domain, spec in domain_specs.items():
        observed_total = int(window_df[spec["count_col"]].sum())
        active_rows = window_df.loc[window_df[spec["count_col"]] > 0].sort_values(
            "day", ascending=False
        )
        finding_rows = active_rows.loc[active_rows[spec["status_col"]] != spec["no_evidence"]]
        display_rows = finding_rows if not finding_rows.empty else active_rows
        findings = [_domain_finding_entry(r, domain) for _, r in display_rows.head(FINDING_LIMIT).iterrows()]

        if observed_total == 0:
            status = "NO RESULTS"
            reason = (
                f"No attributed {domain} Windows events occurred in the last {window_days} days; "
                "excluded from Supervisor fusion rather than imputed as zero risk."
            )
        elif not finding_rows.empty:
            status = "AVAILABLE"
            reason = (
                f"Evaluated {len(active_rows)} active day(s) ({observed_total} attributed events) "
                "using reused domain-agent rule logic over live Windows aggregates."
            )
        else:
            status = "NO RESULTS"
            reason = (
                f"Evaluated {len(active_rows)} active day(s) ({observed_total} attributed events) "
                "using reused domain-agent rule logic; no behavioral anomalies triggered."
            )

        domain_sources[domain] = {
            "classification": "LIVE WINDOWS DATA",
            "status": status,
            "source": spec["module"],
            "scoring_method": "reused_domain_agent_rule_logic",
            "ml_model_used": False,
            "finding_count": int(len(finding_rows)),
            "shown_findings": len(findings),
            "observed_event_count": observed_total,
            "event_window_days": window_days,
            "date_range": (
                {
                    "start": str(active_rows["day_str"].min()),
                    "end": str(active_rows["day_str"].max()),
                }
                if not active_rows.empty
                else None
            ),
            "findings": findings,
            "reason": reason,
            "unavailable_features": (
                ["logon_logoffs"] if domain == "login" else []
            ),
        }

    # Network compatibility verification (explicitly unavailable without HTTP/URL/domain telemetry)
    latest_row_dict = window_df.iloc[-1].to_dict()
    net_compatible, missing_net_features = check_live_network_compatibility(latest_row_dict)
    attributed_net_total = int(window_df["attributed_network_events"].sum()) if "attributed_network_events" in window_df.columns else 0
    unattrib_count = int(unattributed_network.get("total_unattributed_30d") or 0)

    if not net_compatible:
        domain_sources["network"] = {
            "classification": "LIVE WINDOWS DATA",
            "status": "UNAVAILABLE FOR LIVE DATA",
            "source": "src/network_agent/network_agent_v2.py compatibility check + PostgreSQL WFP telemetry",
            "scoring_method": "unavailable_missing_http_features",
            "ml_model_used": False,
            "finding_count": None,
            "observed_event_count": attributed_net_total,
            "event_window_days": window_days,
            "date_range": None,
            "findings": [],
            "missing_features": missing_net_features,
            "unattributed_host_telemetry": unattributed_network,
            "reason": (
                "Network Agent V2 requires HTTP web-visit, URL, and domain features "
                f"({', '.join(missing_net_features[:4])}, …) which are absent from Windows Event Logs, "
                f"and {unattrib_count:,} live WFP (5156/5157) telemetry event(s) have user_name = NULL. "
                "Excluded from Supervisor fusion (never treated as zero risk)."
            ),
        }

    # Live Supervisor Weighted Fusion on latest active day
    latest = window_df.iloc[-1]
    latest_day_str = str(latest["day_str"])
    rule_day = daily_live_rule_scores.get(latest_day_str)

    component_scores: dict[str, dict] = {}
    excluded_agents: list[dict] = []

    if rule_day and rule_day.get("max_score") is not None:
        component_scores["rule"] = {
            "score": round(float(rule_day["max_score"]), 2),
            "weight_configured": SUPERVISOR_LIVE_AGENT_WEIGHTS["rule"],
            "source": "Live Windows Rule-Based Risk Engine (live_event_assessments)",
            "assessed_events": int(rule_day.get("assessed_events") or 0),
        }
    else:
        excluded_agents.append({
            "agent": "rule",
            "reason": "No assessed live_event_assessments records on the latest active day.",
        })

    for domain in ("login", "file", "device"):
        spec = domain_specs[domain]
        observed_30d = domain_sources[domain]["observed_event_count"]
        day_count = int(latest[spec["count_col"]])
        if observed_30d > 0 and day_count > 0:
            component_scores[domain] = {
                "score": round(float(latest[spec["score_col"]]), 2),
                "weight_configured": SUPERVISOR_LIVE_AGENT_WEIGHTS[domain],
                "status": str(latest[spec["status_col"]]),
                "source": spec["module"],
                "events_on_day": day_count,
            }
        else:
            excluded_agents.append({
                "agent": domain,
                "reason": (
                    f"No {domain} events attributed on {latest_day_str}; "
                    "excluded rather than treated as 0 risk."
                ),
            })

    excluded_agents.append({
        "agent": "network",
        "reason": "HTTP URL/domain features unavailable in Windows telemetry and WFP events unattributed.",
    })

    available_weight = sum(c["weight_configured"] for c in component_scores.values())
    if available_weight > 0:
        weighted_sum = sum(
            c["score"] * c["weight_configured"] for c in component_scores.values()
        )
        fused_score = round(min(100.0, max(0.0, weighted_sum / available_weight)), 2)
        risk_level = assign_risk_level(fused_score)
        priority = assign_priority(risk_level)
        for c in component_scores.values():
            c["weight_applied"] = round(c["weight_configured"] / available_weight, 4)

        live_supervisor = {
            "available": True,
            "classification": "LIVE WINDOWS DATA",
            "source": "Compatible Live Supervisor Fusion (reused domain rules + live Risk Engine)",
            "date": latest_day_str,
            "score": fused_score,
            "risk_level": risk_level,
            "priority": priority,
            "scoring_mode": "LIVE_DOMAIN_RULES_REWEIGHTED",
            "ml_models_available": 0,
            "model_inference_status": "NOT_AVAILABLE_LIVE",
            "thresholds": {
                "medium": MEDIUM_THRESHOLD,
                "high": HIGH_THRESHOLD,
            },
            "weights_configured": SUPERVISOR_LIVE_AGENT_WEIGHTS,
            "available_weight_ratio": round(available_weight, 2),
            "component_scores": component_scores,
            "excluded_agents": excluded_agents,
            "unavailable_features": list(UNAVAILABLE_LIVE_FEATURES),
            "note": (
                "Fused only from compatible live rule scores on active channels; "
                "trained CERT ML models (XGBoost, Isolation Forest, Random Forest, LSTM) "
                "and Rule Agent duplicate scoring are NOT included."
            ),
        }
    else:
        live_supervisor = {
            "available": False,
            "status": "NO_COMPATIBLE_SCORES",
            "date": latest_day_str,
            "scoring_mode": "LIVE_DOMAIN_RULES_REWEIGHTED",
            "ml_models_available": 0,
            "model_inference_status": "NOT_AVAILABLE_LIVE",
            "excluded_agents": excluded_agents,
            "reason": "No compatible live rule or domain-agent scores were available on the latest active day.",
        }

    return {
        "available": True,
        "latest_day": latest_day_str,
        "days_aggregated": int(len(window_df)),
        "domain_sources": domain_sources,
        "live_supervisor_assessment": live_supervisor,
    }


def _load_daily_live_rule_scores(conn, monitored_username: str) -> dict[str, dict]:
    short_name = monitored_username.rsplit("\\", 1)[-1]
    rows = conn.execute(
        """
        SELECT ((e.event_timestamp AT TIME ZONE 'Asia/Kolkata')::date)::text AS day_str,
               max(a.risk_score) AS max_score,
               avg(a.risk_score) AS mean_score,
               count(*) AS assessed_events
        FROM security_events AS e
        JOIN live_event_assessments AS a ON a.event_id = e.event_id
        WHERE (
            LOWER(e.user_name) = LOWER(%s)
            OR LOWER(SPLIT_PART(e.user_name, CHR(92), 2)) = LOWER(%s)
        )
          AND a.risk_score IS NOT NULL
        GROUP BY 1
        ORDER BY 1 DESC
        LIMIT 60
        """,
        (monitored_username, short_name),
    ).fetchall()
    result = {}
    for row in rows:
        r = dict(row) if isinstance(row, dict) else {
            "day_str": row[0], "max_score": row[1], "mean_score": row[2], "assessed_events": row[3]
        }
        result[str(r["day_str"])] = {
            "max_score": float(r["max_score"]),
            "mean_score": float(r["mean_score"]),
            "assessed_events": int(r["assessed_events"]),
        }
    return result


def run_live_agent_pipeline_for_user(
    conn,
    monitored_username: str,
    window_days: int = 30,
) -> dict:
    """Load PostgreSQL live events for `monitored_username` and run Stage 1 domain integration."""
    events = load_live_user_events(conn, monitored_username, lookback_days=60)
    features_df = aggregate_live_user_day_features(events, user_label=monitored_username)
    daily_rule_scores = _load_daily_live_rule_scores(conn, monitored_username)
    unattributed_network = load_unattributed_network_summary(conn, window_days=window_days)
    return evaluate_live_domain_agents(
        features_df,
        daily_live_rule_scores=daily_rule_scores,
        unattributed_network=unattributed_network,
        window_days=window_days,
    )
