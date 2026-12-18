from pathlib import Path
import pandas as pd
import numpy as np


# ============================================================
# PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

BEHAVIORAL_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "final_behavioral_features.parquet"
)

TEMPORAL_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "temporal_behavioral_features.parquet"
)

RULE_CONTEXT_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "rule_context_features.parquet"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "device_agent_results.parquet"
)


DEVICE_MAX_SCORE = 17.5

DEVICE_NUMERIC_COLUMNS = [
    "device_events",
    "device_pc_count",
    "device_connects",
    "device_disconnects",
    "device_activity_ratio",
    "device_events_clean_zscore",
    "clean_behavior_deviation",
    "device_events_prev7_mean",
    "device_events_change_7d",
    "temporal_change_count",
    "temporal_change_score",
    "persistent_behavior_flag",
    "connect_events",
    "disconnect_events",
    "connect_disconnect_ratio",
]


def _create_device_explanation(row) -> str:
    evidence = []

    if row["device_strong_zscore_signal"]:
        evidence.append("strong personal device-activity anomaly")
    elif row["device_behavioral_anomaly_signal"]:
        evidence.append("abnormal device activity")

    if row["device_strong_temporal_signal"]:
        evidence.append("strong recent change in device activity")
    elif row["device_temporal_change_signal"]:
        evidence.append("recent change in device activity")

    if row["device_extreme_volume_signal"]:
        evidence.append("very high device activity")
    elif row["device_high_volume_signal"]:
        evidence.append("high device activity")

    if row["device_repeated_interaction_signal"]:
        evidence.append("repeated device interactions")
    if row["device_multiple_pc_signal"]:
        evidence.append("device activity across multiple PCs")
    if row["device_behavior_change_signal"]:
        evidence.append("behavioral and temporal anomaly agreement")

    if not evidence:
        return "No significant device anomaly evidence."
    return "Device evidence: " + ", ".join(evidence) + "."


def score_device_features(
    frame: pd.DataFrame,
    fillna_zero: bool = True,
) -> pd.DataFrame:
    """Apply the existing Device Agent rule scoring to prepared user-day features."""
    df = frame.copy()

    for col in DEVICE_NUMERIC_COLUMNS:
        if col in df.columns:
            series = pd.to_numeric(df[col], errors="coerce")
            df[col] = series.fillna(0) if fillna_zero else series

    device_events = pd.to_numeric(df["device_events"], errors="coerce").fillna(0) if "device_events" in df.columns else pd.Series(0, index=df.index)
    device_pcs = pd.to_numeric(df["device_pc_count"], errors="coerce").fillna(0) if "device_pc_count" in df.columns else pd.Series(0, index=df.index)
    device_connects = pd.to_numeric(df["device_connects"], errors="coerce").fillna(0) if "device_connects" in df.columns else pd.Series(0, index=df.index)
    connect_events = pd.to_numeric(df["connect_events"], errors="coerce").fillna(0) if "connect_events" in df.columns else pd.Series(0, index=df.index)
    disconnect_events = pd.to_numeric(df["disconnect_events"], errors="coerce").fillna(0) if "disconnect_events" in df.columns else pd.Series(0, index=df.index)
    zscore = pd.to_numeric(df["device_events_clean_zscore"], errors="coerce") if "device_events_clean_zscore" in df.columns else pd.Series(np.nan, index=df.index)
    change_7d = pd.to_numeric(df["device_events_change_7d"], errors="coerce") if "device_events_change_7d" in df.columns else pd.Series(np.nan, index=df.index)

    df["device_activity_signal"] = (device_events > 0).astype(int)
    df["device_high_volume_signal"] = (device_events >= 4).astype(int)
    df["device_extreme_volume_signal"] = (device_events >= 8).astype(int)
    df["device_multiple_pc_signal"] = (device_pcs >= 2).astype(int)

    df["device_behavioral_anomaly_signal"] = (zscore >= 2.5).fillna(False).astype(int)
    df["device_strong_zscore_signal"] = (zscore >= 3.0).fillna(False).astype(int)
    df["device_temporal_change_signal"] = (change_7d.abs() >= 0.5).fillna(False).astype(int)
    df["device_strong_temporal_signal"] = (change_7d.abs() >= 1.0).fillna(False).astype(int)
    df["device_behavior_change_signal"] = (
        (df["device_behavioral_anomaly_signal"] == 1)
        & (df["device_temporal_change_signal"] == 1)
    ).astype(int)

    df["device_balanced_usage_signal"] = (
        (connect_events > 0) & (disconnect_events > 0)
    ).astype(int)
    df["device_repeated_interaction_signal"] = (device_connects >= 2).astype(int)

    df["device_behavioral_evidence_score"] = (
        5.0 * df["device_strong_zscore_signal"]
        + 3.0 * df["device_behavioral_anomaly_signal"]
    )
    df["device_temporal_evidence_score"] = (
        3.0 * df["device_strong_temporal_signal"]
        + 1.0 * df["device_temporal_change_signal"]
    )
    df["device_agreement_score"] = 3.0 * df["device_behavior_change_signal"]
    df["device_intensity_score"] = (
        1.0 * df["device_high_volume_signal"]
        + 2.0 * df["device_extreme_volume_signal"]
    )
    df["device_interaction_score"] = 0.75 * df["device_repeated_interaction_signal"]
    df["device_context_score"] = 0.5 * df["device_multiple_pc_signal"]
    df["device_pairing_score"] = 0.25 * df["device_balanced_usage_signal"]

    df["device_agent_score_raw"] = (
        df["device_behavioral_evidence_score"]
        + df["device_temporal_evidence_score"]
        + df["device_agreement_score"]
        + df["device_intensity_score"]
        + df["device_interaction_score"]
        + df["device_context_score"]
        + df["device_pairing_score"]
    )

    df["device_agent_score"] = (
        df["device_agent_score_raw"] / DEVICE_MAX_SCORE * 100
    ).clip(0, 100)

    df["device_evidence_count"] = (
        df["device_behavioral_anomaly_signal"]
        + df["device_temporal_change_signal"]
        + df["device_high_volume_signal"]
        + df["device_extreme_volume_signal"]
        + df["device_repeated_interaction_signal"]
        + df["device_multiple_pc_signal"]
        + df["device_behavior_change_signal"]
    )

    df["device_agent_status"] = "NO_DEVICE_EVIDENCE"

    strong_condition = (
        (df["device_strong_zscore_signal"] == 1)
        | (df["device_behavior_change_signal"] == 1)
        | (
            (df["device_extreme_volume_signal"] == 1)
            & (df["device_strong_temporal_signal"] == 1)
        )
    )
    moderate_condition = (
        ((df["device_behavioral_anomaly_signal"] == 1) & (df["device_temporal_change_signal"] == 1))
        | (df["device_agent_score"] >= 25)
        | (df["device_evidence_count"] >= 3)
    )
    weak_condition = df["device_agent_score"] > 0

    df.loc[weak_condition, "device_agent_status"] = "WEAK_DEVICE_EVIDENCE"
    df.loc[moderate_condition, "device_agent_status"] = "MODERATE_DEVICE_EVIDENCE"
    df.loc[strong_condition, "device_agent_status"] = "STRONG_DEVICE_EVIDENCE"

    invalid_strong = (
        (df["device_agent_status"] == "STRONG_DEVICE_EVIDENCE")
        & ((df["device_agent_score"] <= 0) | (df["device_evidence_count"] <= 0))
    )
    if int(invalid_strong.sum()) > 0:
        df.loc[invalid_strong, "device_agent_status"] = "NO_DEVICE_EVIDENCE"

    df["device_explanation"] = df.apply(_create_device_explanation, axis=1)
    return df


def main():
    print("=" * 70)
    print("CERT r4.1 - DEVICE AGENT")
    print("=" * 70)

    print("\nLoading behavioral features...")
    behavioral = pd.read_parquet(BEHAVIORAL_FILE, engine="fastparquet")
    behavioral["user"] = behavioral["user"].astype(str).str.strip().str.lower()
    behavioral["day"] = pd.to_datetime(behavioral["day"], errors="coerce").dt.normalize()
    print(f"Behavioral rows: {len(behavioral):,}")

    print("\nLoading temporal features...")
    temporal = pd.read_parquet(TEMPORAL_FILE, engine="fastparquet")
    temporal["user"] = temporal["user"].astype(str).str.strip().str.lower()
    temporal["day"] = pd.to_datetime(temporal["day"], errors="coerce").dt.normalize()
    print(f"Temporal rows: {len(temporal):,}")

    print("\nLoading rule context...")
    context = pd.read_parquet(RULE_CONTEXT_FILE, engine="fastparquet")
    context["user"] = context["user"].astype(str).str.strip().str.lower()
    context["day"] = pd.to_datetime(context["day"], errors="coerce").dt.normalize()
    print(f"Context rows: {len(context):,}")

    behavioral_columns = [
        "user", "day", "device_events", "device_pc_count",
        "device_connects", "device_disconnects", "device_activity_ratio",
        "device_events_clean_zscore", "clean_behavior_deviation",
    ]
    temporal_columns = [
        "user", "day", "device_events_prev7_mean", "device_events_change_7d",
        "temporal_change_count", "temporal_change_score", "persistent_behavior_flag",
    ]
    context_columns = [
        "user", "day", "connect_events", "disconnect_events", "connect_disconnect_ratio",
    ]

    behavioral = behavioral[[c for c in behavioral_columns if c in behavioral.columns]]
    temporal = temporal[[c for c in temporal_columns if c in temporal.columns]]
    context = context[[c for c in context_columns if c in context.columns]]

    print("\nMerging device features...")
    df = behavioral.merge(temporal, on=["user", "day"], how="left")
    df = df.merge(context, on=["user", "day"], how="left")
    print(f"Merged rows: {len(df):,}")

    df = score_device_features(df, fillna_zero=True)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUTPUT_FILE, engine="fastparquet", index=False)

    print("\n" + "=" * 70)
    print("DEVICE AGENT SUMMARY")
    print("=" * 70)
    print(f"Rows processed: {len(df):,}")
    print("\nStatus distribution:")
    print(df["device_agent_status"].value_counts().to_string())
    print("\nEvidence-count distribution:")
    print(df["device_evidence_count"].value_counts().sort_index().to_string())
    print("\nSignal counts:")
    signal_columns = [
        "device_activity_signal", "device_high_volume_signal",
        "device_extreme_volume_signal", "device_multiple_pc_signal",
        "device_behavioral_anomaly_signal", "device_strong_zscore_signal",
        "device_temporal_change_signal", "device_strong_temporal_signal",
        "device_behavior_change_signal", "device_balanced_usage_signal",
        "device_repeated_interaction_signal",
    ]
    for signal in signal_columns:
        print(f"{signal:<42}{int(df[signal].sum()):,}")
    print("\nScore statistics:")
    print(df["device_agent_score"].describe().to_string())
    print("\nSaved to:")
    print(OUTPUT_FILE)
    print("\n" + "=" * 70)
    print("DEVICE AGENT COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()