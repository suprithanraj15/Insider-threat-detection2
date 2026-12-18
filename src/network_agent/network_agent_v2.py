# ============================================================
# CERT r4.1 - NETWORK AGENT V2
# ============================================================
#
# Purpose:
#   Network-focused insider-threat detection using:
#   1. Behavioral network features
#   2. Temporal network behavior
#   3. Network persistence
#   4. Personal-baseline deviation
#   5. Multi-signal evidence aggregation
#
# Output:
#   data/outputs/network_agent_v2_results.parquet
#
# ============================================================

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

# CORRECT TEMPORAL FEATURE FILE
# Created by build_temporal_features.py
TEMPORAL_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "temporal_behavioral_features.parquet"
)

PERSISTENCE_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "network_persistence_features.parquet"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "data"
    / "outputs"
    / "network_agent_v2_results.parquet"
)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def safe_numeric(data, column, default=0.0):
    """
    Convert a column to numeric safely.
    Missing/non-numeric values become the supplied default.
    """
    if column not in data.columns:
        return pd.Series(
            default,
            index=data.index,
            dtype=float
        )

    return pd.to_numeric(
        data[column],
        errors="coerce"
    ).fillna(default)


def safe_bool(data, column):
    """
    Convert a column into a boolean signal safely.
    """
    if column not in data.columns:
        return pd.Series(False, index=data.index)

    return data[column].fillna(False).astype(bool)


NETWORK_SIGNAL_COLUMNS = [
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
]

NETWORK_REQUIRED_FEATURES = (
    "web_visits",
    "unique_urls",
    "unique_domains",
    "web_visits_clean_zscore",
    "high_web_days_prev7",
    "high_web_days_prev14",
    "web_visits_prev7_mean",
    "personal_web_ratio",
    "personal_url_ratio",
    "personal_domain_ratio",
)


def check_live_network_compatibility(features: dict) -> tuple[bool, list[str]]:
    """Verify whether all Network Agent V2 HTTP/URL/domain features are actually present."""
    missing = [
        col for col in NETWORK_REQUIRED_FEATURES
        if col not in features or features.get(col) is None or pd.isna(features.get(col))
    ]
    return len(missing) == 0, missing


def score_network_features(
    frame: pd.DataFrame,
    thresholds: dict | None = None,
    max_raw_score: float | None = None,
) -> pd.DataFrame:
    """Apply the existing Network Agent V2 rule scoring to prepared HTTP/web features."""
    data = frame.copy()

    data["web_visits"] = safe_numeric(data, "web_visits")
    data["unique_urls"] = safe_numeric(data, "unique_urls")
    data["unique_domains"] = safe_numeric(data, "unique_domains")

    if "web_visits_clean_zscore" in data.columns:
        data["web_visits_clean_zscore"] = safe_numeric(data, "web_visits_clean_zscore")
    else:
        mean_web = data["web_visits"].mean()
        std_web = data["web_visits"].std()
        if std_web > 0:
            data["web_visits_clean_zscore"] = (data["web_visits"] - mean_web) / std_web
        else:
            data["web_visits_clean_zscore"] = 0.0

    for col in (
        "high_web_days_prev7",
        "high_web_days_prev14",
        "network_persistence_ratio",
        "web_visits_prev7_mean",
        "web_visits_prev14_mean",
        "unique_urls_prev7_mean",
        "unique_domains_prev7_mean",
        "personal_web_ratio",
        "personal_url_ratio",
        "personal_domain_ratio",
    ):
        data[col] = safe_numeric(data, col)

    thresholds = thresholds or {}
    web_threshold = thresholds.get("web_visits_q90", data["web_visits"].quantile(0.90))
    url_q75 = thresholds.get("unique_urls_q75", data["unique_urls"].quantile(0.75))
    url_threshold = thresholds.get("unique_urls_q90", data["unique_urls"].quantile(0.90))
    domain_threshold = thresholds.get("unique_domains_q90", data["unique_domains"].quantile(0.90))

    data["v2_web_anomaly"] = data["web_visits_clean_zscore"] >= 3
    data["v2_strong_web_anomaly"] = data["web_visits_clean_zscore"] >= 5
    data["v2_high_web_activity"] = data["web_visits"] >= web_threshold
    data["v2_network_intensity"] = (
        (data["web_visits"] >= web_threshold)
        & (data["unique_urls"] >= url_q75)
    )
    data["v2_url_diversity"] = data["unique_urls"] >= url_threshold
    data["v2_domain_diversity"] = data["unique_domains"] >= domain_threshold

    data["v2_persistent_activity"] = data["high_web_days_prev7"] >= 3
    data["v2_strong_persistent_activity"] = data["high_web_days_prev7"] >= 5
    data["v2_persistent_activity_14d"] = data["high_web_days_prev14"] >= 5

    data["v2_current_past_agreement"] = (
        data["v2_high_web_activity"] & (data["high_web_days_prev7"] >= 2)
    )
    data["v2_strong_persistence_agreement"] = (
        data["v2_strong_persistent_activity"] & data["v2_web_anomaly"]
    )

    data["v2_personal_web_increase"] = data["personal_web_ratio"] >= 2.0
    data["v2_strong_personal_web_increase"] = data["personal_web_ratio"] >= 3.0
    data["v2_personal_diversity_change"] = (
        (data["personal_url_ratio"] >= 1.5)
        | (data["personal_domain_ratio"] >= 1.5)
    )

    data["v2_temporal_change"] = (
        (data["web_visits_prev7_mean"] > 0)
        & (data["web_visits"] >= data["web_visits_prev7_mean"] * 1.5)
    )
    data["v2_strong_temporal_change"] = (
        (data["web_visits_prev7_mean"] > 0)
        & (data["web_visits"] >= data["web_visits_prev7_mean"] * 2.0)
    )
    data["v2_behavior_change_agreement"] = (
        data["v2_temporal_change"]
        & (data["v2_url_diversity"] | data["v2_domain_diversity"])
    )

    data["network_v2_raw_score"] = 0.0
    score_weights = [
        ("v2_strong_web_anomaly", 5.0),
        ("v2_web_anomaly", 3.0),
        ("v2_high_web_activity", 1.0),
        ("v2_network_intensity", 1.5),
        ("v2_url_diversity", 1.0),
        ("v2_domain_diversity", 1.0),
        ("v2_persistent_activity", 1.5),
        ("v2_strong_persistent_activity", 2.0),
        ("v2_persistent_activity_14d", 1.5),
        ("v2_current_past_agreement", 1.5),
        ("v2_strong_persistence_agreement", 2.0),
        ("v2_personal_web_increase", 2.0),
        ("v2_strong_personal_web_increase", 2.5),
        ("v2_personal_diversity_change", 1.0),
        ("v2_temporal_change", 1.5),
        ("v2_strong_temporal_change", 2.0),
        ("v2_behavior_change_agreement", 2.0),
    ]
    for signal_col, weight in score_weights:
        data.loc[data[signal_col], "network_v2_raw_score"] += weight

    norm_max = float(data["network_v2_raw_score"].max()) if max_raw_score is None else float(max_raw_score)
    if norm_max > 0:
        data["network_v2_score"] = (data["network_v2_raw_score"] / norm_max * 100).clip(0, 100)
    else:
        data["network_v2_score"] = 0.0

    data["network_v2_evidence_count"] = data[NETWORK_SIGNAL_COLUMNS].astype(int).sum(axis=1)

    data["network_v2_status"] = "NO_NETWORK_EVIDENCE"
    data.loc[
        (data["network_v2_evidence_count"] >= 1) & (data["network_v2_evidence_count"] <= 2),
        "network_v2_status",
    ] = "WEAK_NETWORK_V2_EVIDENCE"
    data.loc[
        (data["network_v2_evidence_count"] >= 3) & (data["network_v2_evidence_count"] <= 5),
        "network_v2_status",
    ] = "MODERATE_NETWORK_V2_EVIDENCE"
    data.loc[
        data["network_v2_evidence_count"] >= 6,
        "network_v2_status",
    ] = "STRONG_NETWORK_V2_EVIDENCE"
    return data


def main():
    print("=" * 70)
    print("NETWORK AGENT V2")
    print("=" * 70)

    print("\nLoading behavioral features...")
    if not BEHAVIORAL_FILE.exists():
        raise FileNotFoundError(f"\nBehavioral features not found:\n{BEHAVIORAL_FILE}")
    behavioral = pd.read_parquet(BEHAVIORAL_FILE)
    print(f"Behavioral rows: {len(behavioral):,}")

    print("\nLoading temporal features...")
    if not TEMPORAL_FILE.exists():
        raise FileNotFoundError(f"\nTemporal behavioral features not found:\n{TEMPORAL_FILE}")
    temporal = pd.read_parquet(TEMPORAL_FILE)
    print(f"Temporal rows: {len(temporal):,}")

    print("\nLoading persistence features...")
    if not PERSISTENCE_FILE.exists():
        raise FileNotFoundError(f"\nNetwork persistence features not found:\n{PERSISTENCE_FILE}")
    persistence = pd.read_parquet(PERSISTENCE_FILE)
    print(f"Persistence rows: {len(persistence):,}")

    for df in [behavioral, temporal, persistence]:
        if "user" in df.columns:
            df["user"] = df["user"].astype(str).str.strip().str.lower()
        if "day" in df.columns:
            df["day"] = pd.to_datetime(df["day"], errors="coerce").dt.normalize()

    behavioral = behavioral.drop_duplicates(subset=["user", "day"])
    temporal = temporal.drop_duplicates(subset=["user", "day"])
    persistence = persistence.drop_duplicates(subset=["user", "day"])

    print("\nMerging feature groups...")
    data = behavioral.copy()
    data = data.merge(temporal, on=["user", "day"], how="left", suffixes=("", "_temporal"))
    data = data.merge(persistence, on=["user", "day"], how="left", suffixes=("", "_persistence"))
    print(f"Merged rows: {len(data):,}")

    print("\nCreating Network Agent V2 signals & risk score...")
    data = score_network_features(data)

    max_raw_score = data["network_v2_raw_score"].max()
    print(f"Maximum raw score observed: {max_raw_score:.4f}")

    print("\n" + "=" * 70)
    print("NETWORK AGENT V2 SUMMARY")
    print("=" * 70)
    print(f"Rows: {len(data):,}")
    print(f"Users: {data['user'].nunique():,}")
    print(f"Score mean: {data['network_v2_score'].mean():.4f}")
    print(f"Score median: {data['network_v2_score'].median():.4f}")
    print(f"Score maximum: {data['network_v2_score'].max():.4f}")

    print("\nStatus distribution:")
    print(data["network_v2_status"].value_counts())

    print("\nEvidence-count distribution:")
    print(data["network_v2_evidence_count"].value_counts().sort_index())

    print("\nSignal counts:")
    for column in NETWORK_SIGNAL_COLUMNS:
        print(f"{column}: {int(data[column].sum()):,}")

    print("\n" + "=" * 70)
    print("TOP 20 NETWORK V2 SCORES")
    print("=" * 70)
    top_columns = [
        "user", "day", "web_visits", "unique_urls", "unique_domains",
        "web_visits_clean_zscore", "high_web_days_prev7", "network_persistence_ratio",
        "network_v2_score", "network_v2_evidence_count", "network_v2_status",
    ]
    available_top_columns = [column for column in top_columns if column in data.columns]
    print(data[available_top_columns].sort_values("network_v2_score", ascending=False).head(20).to_string(index=False))

    data.to_parquet(OUTPUT_FILE, index=False)
    print("\nOutput saved to:")
    print(OUTPUT_FILE)
    print("\n" + "=" * 70)
    print("NETWORK AGENT V2 COMPLETE")
    print("=" * 70)


if __name__ == "__main__":
    main()