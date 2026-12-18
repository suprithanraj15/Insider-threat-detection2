from pathlib import Path
import pandas as pd
import numpy as np


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
OUTPUT_DIR = PROJECT_ROOT / "data" / "outputs"

BEHAVIORAL_FILE = OUTPUT_DIR / "final_behavioral_features.parquet"
TEMPORAL_FILE = OUTPUT_DIR / "temporal_behavioral_features.parquet"
CONTEXT_FILE = OUTPUT_DIR / "rule_context_features.parquet"


FILE_NUMERIC_COLUMNS = [
    "file_events",
    "file_pc_count",
    "unique_files",
    "file_events_clean_zscore",
    "file_events_prev7_mean",
    "file_events_change_7d",
    "temporal_change_count",
    "temporal_change_score",
    "unique_file_extensions",
    "executable_files",
    "archive_files",
]

FILE_MAX_SCORE = (
    5.0      # behavioral
    + 3.0    # temporal
    + 3.0    # behavioral-temporal agreement
    + 2.0    # activity context
    + 3.0    # file-type context
    + 3.0    # executable anomaly bonus
)


def _classify_file_status(row) -> str:
    score = row["file_agent_score"]
    evidence = row["file_evidence_count"]
    behavioral_anomaly = row["file_behavioral_anomaly_signal"]
    strong_zscore = row["file_strong_zscore_signal"]
    behavior_change = row["file_behavior_change_signal"]
    executable_anomaly = row["file_executable_anomaly_signal"]

    if (
        (behavioral_anomaly and behavior_change)
        or strong_zscore
        or executable_anomaly
        or evidence >= 5
    ):
        return "STRONG_FILE_EVIDENCE"

    if (
        score >= 25
        or evidence >= 3
        or (behavioral_anomaly and row["file_temporal_change_signal"])
    ):
        return "MODERATE_FILE_EVIDENCE"

    if score > 0 or evidence >= 1:
        return "WEAK_FILE_EVIDENCE"

    return "NO_FILE_EVIDENCE"


def _build_file_explanation(row) -> str:
    evidence = []

    if row["file_strong_zscore_signal"]:
        evidence.append("strong deviation from user's normal file activity")
    elif row["file_behavioral_anomaly_signal"]:
        evidence.append("unusual file activity compared with behavioral baseline")

    if row["file_strong_temporal_signal"]:
        evidence.append("strong recent increase in file activity")
    elif row["file_temporal_change_signal"]:
        evidence.append("recent increase in file activity")

    if row["file_behavior_change_signal"]:
        evidence.append("behavioral and temporal anomaly agreement")
    if row["file_high_volume_signal"]:
        evidence.append("high file activity")
    if row["file_high_diversity_signal"]:
        evidence.append("high file diversity")
    if row["file_executable_signal"]:
        evidence.append("executable file activity")
    if row["file_executable_anomaly_signal"]:
        evidence.append("executable activity combined with behavioral anomaly")
    if row["file_archive_signal"]:
        evidence.append("archive file activity")

    if not evidence:
        return "No significant file-based anomaly detected."
    return "File evidence: " + ", ".join(evidence) + "."


def score_file_features(
    frame: pd.DataFrame,
    fillna_zero: bool = True,
) -> pd.DataFrame:
    """Apply the existing File Agent V2 rule scoring to prepared user-day features."""
    data = frame.copy()

    for column in FILE_NUMERIC_COLUMNS:
        if column in data.columns:
            series = pd.to_numeric(data[column], errors="coerce")
            data[column] = series.fillna(0) if fillna_zero else series

    zscore = pd.to_numeric(data["file_events_clean_zscore"], errors="coerce") if "file_events_clean_zscore" in data.columns else pd.Series(np.nan, index=data.index)
    change_7d = pd.to_numeric(data["file_events_change_7d"], errors="coerce") if "file_events_change_7d" in data.columns else pd.Series(np.nan, index=data.index)
    file_events = pd.to_numeric(data["file_events"], errors="coerce").fillna(0) if "file_events" in data.columns else pd.Series(0, index=data.index)
    unique_files = pd.to_numeric(data["unique_files"], errors="coerce").fillna(0) if "unique_files" in data.columns else pd.Series(0, index=data.index)
    unique_exts = pd.to_numeric(data["unique_file_extensions"], errors="coerce").fillna(0) if "unique_file_extensions" in data.columns else pd.Series(0, index=data.index)
    exec_files = pd.to_numeric(data["executable_files"], errors="coerce").fillna(0) if "executable_files" in data.columns else pd.Series(0, index=data.index)
    arch_files = pd.to_numeric(data["archive_files"], errors="coerce").fillna(0) if "archive_files" in data.columns else pd.Series(0, index=data.index)

    data["file_behavioral_anomaly_signal"] = (zscore >= 2.5).fillna(False).astype(int)
    data["file_strong_zscore_signal"] = (zscore >= 3.0).fillna(False).astype(int)
    data["file_temporal_change_signal"] = (change_7d.abs() >= 0.5).fillna(False).astype(int)
    data["file_strong_temporal_signal"] = (change_7d.abs() >= 1.0).fillna(False).astype(int)
    data["file_behavior_change_signal"] = (
        (data["file_behavioral_anomaly_signal"] == 1)
        & (data["file_temporal_change_signal"] == 1)
    ).astype(int)

    data["file_high_volume_signal"] = (file_events >= 5).astype(int)
    data["file_high_diversity_signal"] = (unique_files >= 5).astype(int)
    data["file_extension_diversity_signal"] = (unique_exts >= 2).astype(int)

    data["file_executable_signal"] = (exec_files > 0).astype(int)
    data["file_executable_anomaly_signal"] = (
        (exec_files > 0) & (data["file_behavioral_anomaly_signal"] == 1)
    ).astype(int)
    data["file_archive_signal"] = (arch_files > 0).astype(int)

    data["file_volume_anomaly_signal"] = (
        (data["file_high_volume_signal"] == 1)
        & (data["file_behavioral_anomaly_signal"] == 1)
    ).astype(int)
    data["file_diversity_anomaly_signal"] = (
        (data["file_high_diversity_signal"] == 1)
        & (data["file_behavioral_anomaly_signal"] == 1)
    ).astype(int)

    data["behavioral_evidence_score"] = np.select(
        [data["file_strong_zscore_signal"] == 1, data["file_behavioral_anomaly_signal"] == 1],
        [5.0, 3.0],
        default=0.0,
    )
    data["temporal_evidence_score"] = np.select(
        [data["file_strong_temporal_signal"] == 1, data["file_temporal_change_signal"] == 1],
        [3.0, 1.0],
        default=0.0,
    )
    data["behavior_temporal_agreement_score"] = 3.0 * data["file_behavior_change_signal"]
    data["activity_context_score"] = (
        0.75 * data["file_high_volume_signal"]
        + 0.75 * data["file_high_diversity_signal"]
        + 0.50 * data["file_extension_diversity_signal"]
    )
    data["file_type_context_score"] = (
        2.0 * data["file_executable_signal"]
        + 1.0 * data["file_archive_signal"]
    )
    data["file_type_anomaly_bonus"] = 3.0 * data["file_executable_anomaly_signal"]

    data["file_agent_score_raw"] = (
        data["behavioral_evidence_score"]
        + data["temporal_evidence_score"]
        + data["behavior_temporal_agreement_score"]
        + data["activity_context_score"]
        + data["file_type_context_score"]
        + data["file_type_anomaly_bonus"]
    )
    data["file_agent_score"] = (data["file_agent_score_raw"] / FILE_MAX_SCORE * 100).clip(0, 100)

    data["file_evidence_count"] = (
        (data["behavioral_evidence_score"] > 0).astype(int)
        + (data["temporal_evidence_score"] > 0).astype(int)
        + (data["file_high_volume_signal"] > 0).astype(int)
        + (data["file_high_diversity_signal"] > 0).astype(int)
        + (data["file_extension_diversity_signal"] > 0).astype(int)
        + (data["file_executable_signal"] > 0).astype(int)
        + (data["file_archive_signal"] > 0).astype(int)
    )

    data["file_agent_status"] = data.apply(_classify_file_status, axis=1)
    data["file_explanation"] = data.apply(_build_file_explanation, axis=1)
    return data


def _normalize(df):
    df = df.copy()
    df["user"] = df["user"].astype(str).str.lower().str.strip()
    df["day"] = pd.to_datetime(df["day"]).dt.normalize()
    return df


def main():
    print("=" * 80)
    print("FILE AGENT V2")
    print("=" * 80)

    behavioral = _normalize(pd.read_parquet(BEHAVIORAL_FILE, engine="fastparquet"))
    temporal = _normalize(pd.read_parquet(TEMPORAL_FILE, engine="fastparquet"))
    context = _normalize(pd.read_parquet(CONTEXT_FILE, engine="fastparquet"))

    print(f"\nBehavioral rows : {len(behavioral):,}")
    print(f"Temporal rows   : {len(temporal):,}")
    print(f"Context rows    : {len(context):,}")

    data = behavioral.merge(
        temporal[
            [
                "user",
                "day",
                "file_events_prev7_mean",
                "file_events_change_7d",
                "temporal_change_count",
                "temporal_change_score",
            ]
        ],
        on=["user", "day"],
        how="left",
    )

    data = data.merge(
        context[
            [
                "user",
                "day",
                "unique_file_extensions",
                "executable_files",
                "archive_files",
            ]
        ],
        on=["user", "day"],
        how="left",
    )

    print(f"Merged rows     : {len(data):,}")
    data = score_file_features(data, fillna_zero=True)

    print("\n" + "=" * 80)
    print("FILE AGENT V2 SUMMARY")
    print("=" * 80)

    print("\nStatus distribution:")
    print(data["file_agent_status"].value_counts().to_string())

    print("\nEvidence count distribution:")
    print(data["file_evidence_count"].value_counts().sort_index().to_string())

    print("\nImportant signal counts:")
    important_signals = [
        "file_behavioral_anomaly_signal",
        "file_strong_zscore_signal",
        "file_temporal_change_signal",
        "file_strong_temporal_signal",
        "file_behavior_change_signal",
        "file_volume_anomaly_signal",
        "file_diversity_anomaly_signal",
        "file_executable_signal",
        "file_executable_anomaly_signal",
        "file_high_volume_signal",
        "file_high_diversity_signal",
        "file_archive_signal",
    ]
    for signal in important_signals:
        print(f"{signal:45s}: {int(data[signal].sum()):,}")

    print("\nScore statistics:")
    print(f"Mean  : {data['file_agent_score'].mean():.4f}")
    print(f"Median: {data['file_agent_score'].median():.4f}")
    print(f"Max   : {data['file_agent_score'].max():.4f}")

    output_file = OUTPUT_DIR / "file_agent_v2_results.parquet"
    output_columns = [
        "user",
        "day",
        "file_events",
        "file_pc_count",
        "unique_files",
        "unique_file_extensions",
        "executable_files",
        "archive_files",
        "file_events_prev7_mean",
        "file_events_change_7d",
        "temporal_change_count",
        "temporal_change_score",
        "file_behavioral_anomaly_signal",
        "file_strong_zscore_signal",
        "file_temporal_change_signal",
        "file_strong_temporal_signal",
        "file_behavior_change_signal",
        "file_high_volume_signal",
        "file_high_diversity_signal",
        "file_extension_diversity_signal",
        "file_executable_signal",
        "file_executable_anomaly_signal",
        "file_archive_signal",
        "file_volume_anomaly_signal",
        "file_diversity_anomaly_signal",
        "behavioral_evidence_score",
        "temporal_evidence_score",
        "behavior_temporal_agreement_score",
        "activity_context_score",
        "file_type_context_score",
        "file_type_anomaly_bonus",
        "file_evidence_count",
        "file_agent_score_raw",
        "file_agent_score",
        "file_agent_status",
        "file_explanation",
    ]
    output_columns = [column for column in output_columns if column in data.columns]
    data[output_columns].to_parquet(output_file, index=False, engine="fastparquet")

    print("\n" + "=" * 80)
    print("FILE AGENT V2 COMPLETE")
    print("=" * 80)
    print(f"Rows   : {len(data):,}")
    print(f"Output : {output_file}")


if __name__ == "__main__":
    main()