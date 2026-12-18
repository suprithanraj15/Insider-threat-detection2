from pathlib import Path
import pandas as pd
import numpy as np


# ============================================================
# PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

BEHAVIOR_FILE = PROJECT_ROOT / "data" / "outputs" / "final_behavioral_features.parquet"
CONTEXT_FILE = PROJECT_ROOT / "data" / "outputs" / "rule_context_features.parquet"

OUTPUT_FILE = PROJECT_ROOT / "data" / "outputs" / "final_rule_agent_results.parquet"


PRIMARY_RULE_COLUMNS = [
    "rule_high_activity",
    "rule_unusual_logon",
    "rule_unusual_device",
    "rule_unusual_file",
    "rule_unusual_email",
    "rule_unusual_web",
    "rule_behavior_deviation",
]

SUPPORTING_RULE_COLUMNS = [
    "rule_after_hours_login",
    "rule_device_connection_pattern",
    "rule_multiple_logon_pcs",
    "rule_multiple_device_pcs",
    "rule_file_type_activity",
]

PRIMARY_RULE_NAMES = {
    "rule_high_activity": "High overall activity",
    "rule_unusual_logon": "Unusual logon activity",
    "rule_unusual_device": "Unusual device activity",
    "rule_unusual_file": "Unusual file activity",
    "rule_unusual_email": "Unusual email activity",
    "rule_unusual_web": "Unusual web activity",
    "rule_behavior_deviation": "Overall behavioral deviation",
}

SUPPORTING_RULE_NAMES = {
    "rule_after_hours_login": "After-hours login",
    "rule_device_connection_pattern": "Device connection pattern",
    "rule_multiple_logon_pcs": "Multiple logon PCs",
    "rule_multiple_device_pcs": "Multiple device PCs",
    "rule_file_type_activity": "File type activity",
}

NUMERIC_CONTEXT_COLUMNS = [
    "after_hours_logons",
    "connect_events",
    "connect_disconnect_ratio",
    "unique_logon_pcs",
    "unique_device_pcs",
    "unique_file_extensions",
]


def build_explanation(row) -> str:
    explanations = []
    for rule, name in PRIMARY_RULE_NAMES.items():
        if bool(row.get(rule)):
            explanations.append(f"Primary: {name}")
    for rule, name in SUPPORTING_RULE_NAMES.items():
        if bool(row.get(rule)):
            explanations.append(f"Supporting: {name}")
    return "; ".join(explanations)


def score_rule_features(
    frame: pd.DataFrame,
    fillna_zero: bool = True,
    available_primary_rules: list[str] | None = None,
) -> pd.DataFrame:
    """Apply the existing Rule Agent (heuristic) scoring to prepared user-day features."""
    df = frame.copy()

    for col in NUMERIC_CONTEXT_COLUMNS:
        if col in df.columns:
            series = pd.to_numeric(df[col], errors="coerce")
            df[col] = series.fillna(0) if fillna_zero else series

    def _num(col_name: str) -> pd.Series:
        if col_name not in df.columns:
            return pd.Series(np.nan, index=df.index)
        return pd.to_numeric(df[col_name], errors="coerce")

    df["rule_high_activity"] = (_num("total_activity_clean_zscore") >= 3).fillna(False)
    df["rule_unusual_logon"] = (_num("logon_events_clean_zscore") >= 3).fillna(False)
    df["rule_unusual_device"] = (_num("device_events_clean_zscore") >= 3).fillna(False)
    df["rule_unusual_file"] = (_num("file_events_clean_zscore") >= 3).fillna(False)
    df["rule_unusual_email"] = (_num("emails_sent_clean_zscore") >= 3).fillna(False)
    df["rule_unusual_web"] = (_num("web_visits_clean_zscore") >= 3).fillna(False)
    df["rule_behavior_deviation"] = (_num("clean_behavior_deviation") >= 3).fillna(False)

    df["rule_after_hours_login"] = (_num("after_hours_logons") > 0).fillna(False)
    df["rule_device_connection_pattern"] = (
        (_num("connect_events") > 0).fillna(False)
        & (_num("connect_disconnect_ratio") >= 0.5).fillna(False)
    )
    df["rule_multiple_logon_pcs"] = (_num("unique_logon_pcs") >= 2).fillna(False)
    df["rule_multiple_device_pcs"] = (_num("unique_device_pcs") >= 2).fillna(False)
    df["rule_file_type_activity"] = (_num("unique_file_extensions") > 0).fillna(False)

    active_primary = list(available_primary_rules or PRIMARY_RULE_COLUMNS)
    denominator = max(1, len(active_primary))

    df["primary_rule_count"] = df[active_primary].sum(axis=1)
    df["supporting_rule_count"] = df[SUPPORTING_RULE_COLUMNS].sum(axis=1)
    df["rule_alert_count"] = df["primary_rule_count"] + df["supporting_rule_count"]
    df["rule_score"] = df["primary_rule_count"] / denominator * 100

    df["rule_triggered"] = (
        (df["primary_rule_count"] >= 2)
        | ((df["primary_rule_count"] >= 1) & (df["supporting_rule_count"] >= 2))
    )

    df["threat_level"] = "NORMAL"
    df.loc[df["primary_rule_count"] == 1, "threat_level"] = "LOW"
    medium_condition = (
        (df["primary_rule_count"] >= 2)
        | ((df["primary_rule_count"] >= 1) & (df["supporting_rule_count"] >= 2))
    )
    df.loc[medium_condition, "threat_level"] = "MEDIUM"
    high_condition = (
        (df["primary_rule_count"] >= 3)
        | ((df["primary_rule_count"] >= 2) & (df["supporting_rule_count"] >= 2))
    )
    df.loc[high_condition, "threat_level"] = "HIGH"

    df["triggered_rules"] = df.apply(build_explanation, axis=1)
    return df


def main():
    print("=" * 70)
    print("FINAL RULE AGENT - REVISED VERSION")
    print("=" * 70)

    print("\nLoading behavioral features...")
    behavior_df = pd.read_parquet(BEHAVIOR_FILE)

    print("Loading rule context features...")
    context_df = pd.read_parquet(CONTEXT_FILE)

    print(f"Behavioral rows : {len(behavior_df):,}")
    print(f"Context rows    : {len(context_df):,}")

    context_columns = [
        "user", "day", "after_hours_logons", "connect_events",
        "connect_disconnect_ratio", "unique_logon_pcs",
        "unique_device_pcs", "unique_file_extensions",
    ]
    context_df = context_df[context_columns].copy()

    df = behavior_df.merge(
        context_df,
        on=["user", "day"],
        how="left",
        validate="one_to_one",
    )
    print(f"Merged rows    : {len(df):,}")

    df = score_rule_features(df, fillna_zero=True)
    df.to_parquet(OUTPUT_FILE, index=False)

    print("\n" + "=" * 70)
    print("REVISED RULE AGENT SUMMARY")
    print("=" * 70)
    print(f"\nRows processed       : {len(df):,}")
    print(f"Rule-triggered days  : {df['rule_triggered'].sum():,}")
    print("\nThreat levels:")
    print(df["threat_level"].value_counts().sort_index())
    print("\nPrimary rule counts:")
    print(df["primary_rule_count"].value_counts().sort_index())
    print("\nSupporting rule counts:")
    print(df["supporting_rule_count"].value_counts().sort_index())
    print("\nPrimary rule contributions:")
    for rule in PRIMARY_RULE_COLUMNS:
        print(f"{rule:<35} {df[rule].sum():,}")
    print("\nSupporting context contributions:")
    for rule in SUPPORTING_RULE_COLUMNS:
        print(f"{rule:<35} {df[rule].sum():,}")
    print("\nOutput saved to:")
    print(OUTPUT_FILE)
    print("\n" + "=" * 70)
    print("RULE AGENT COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    main()