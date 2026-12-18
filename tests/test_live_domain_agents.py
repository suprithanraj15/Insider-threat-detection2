import unittest
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from src.device_agent.device_agent import score_device_features
from src.file_agent.file_agent_v2 import score_file_features
from src.integration.live_agent_pipeline import evaluate_live_domain_agents
from src.live_processor.live_feature_aggregator import (
    UNAVAILABLE_LIVE_FEATURES,
    aggregate_live_user_day_features,
)
from src.login_agent.login_agent import CERT_LOGIN_MAX_SCORE, score_login_features
from src.network_agent.network_agent_v2 import (
    check_live_network_compatibility,
    score_network_features,
)
from src.rule_agent.rule_agent_final import score_rule_features

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestStage1LiveDomainAgents(unittest.TestCase):
    def test_ist_user_day_aggregation_and_unavailable_features(self):
        # 2026-12-17 19:00 UTC == 2026-12-18 00:30 IST (off-hours next IST day)
        # 2026-12-17 05:00 UTC == 2026-12-17 10:30 IST (work-hours)
        events = [
            {
                "event_id": 1,
                "event_timestamp": datetime(2026, 12, 14, 5, 0, tzinfo=timezone.utc),
                "host_name": "HOST-A",
                "user_name": "USER",
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "details": {},
            },
            {
                "event_id": 2,
                "event_timestamp": datetime(2026, 12, 15, 5, 0, tzinfo=timezone.utc),
                "host_name": "HOST-A",
                "user_name": "USER",
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "details": {},
            },
            {
                "event_id": 3,
                "event_timestamp": datetime(2026, 12, 16, 5, 0, tzinfo=timezone.utc),
                "host_name": "HOST-A",
                "user_name": "USER",
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "details": {},
            },
            {
                "event_id": 4,
                "event_timestamp": datetime(2026, 12, 17, 19, 0, tzinfo=timezone.utc),
                "host_name": "HOST-B",
                "user_name": r"HOST-B\USER",
                "event_code": "4625",
                "event_category": "LOGON_FAILURE",
                "details": {"workstation": "WS-99"},
            },
            {
                "event_id": 5,
                "event_timestamp": datetime(2026, 12, 17, 19, 5, tzinfo=timezone.utc),
                "host_name": "HOST-B",
                "user_name": r"HOST-B\USER",
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "details": {"file_path": r"C:\Users\USER\Downloads\tool.exe"},
            },
            {
                "event_id": 6,
                "event_timestamp": datetime(2026, 12, 17, 19, 10, tzinfo=timezone.utc),
                "host_name": "HOST-B",
                "user_name": r"HOST-B\USER",
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "details": {"file_path": r"C:\Users\USER\Downloads\bundle.zip"},
            },
            {
                "event_id": 7,
                "event_timestamp": datetime(2026, 12, 17, 19, 15, tzinfo=timezone.utc),
                "host_name": "HOST-B",
                "user_name": "USER",
                "event_code": "2100",
                "event_category": "DEVICE_ACTIVITY",
                "details": {"device_action": "CONNECTED"},
            },
        ]
        df = aggregate_live_user_day_features(events, user_label="USER")
        self.assertEqual(len(df), 4)
        self.assertEqual(df.iloc[-1]["day_str"], "2026-12-18")
        self.assertEqual(int(df.iloc[-1]["after_hours_logons"]), 1)
        self.assertEqual(int(df.iloc[-1]["logon_failures"]), 1)
        self.assertEqual(int(df.iloc[-1]["executable_files"]), 1)
        self.assertEqual(int(df.iloc[-1]["archive_files"]), 1)
        self.assertEqual(int(df.iloc[-1]["device_connects"]), 1)

        # Day 0 lacks baseline history -> clean z-score must be NaN/None, not arbitrary 0
        self.assertTrue(pd.isna(df.iloc[0]["logon_events_clean_zscore"]))
        self.assertEqual(df.iloc[0]["login_baseline_status"], "insufficient_history")

        # Unavailable CERT-only features remain None/NaN
        for col in UNAVAILABLE_LIVE_FEATURES:
            self.assertTrue(pd.isna(df.iloc[-1][col]), f"{col} should remain unavailable")

    def test_missing_baseline_features_do_not_trigger_false_anomalies(self):
        row = pd.DataFrame([{
            "user": "USER",
            "day": pd.Timestamp("2026-12-18"),
            "logon_events": 1,
            "total_logon_events": 1,
            "after_hours_logons": 0,
            "unique_logon_pcs": 1,
            "after_hours_logon_ratio": 0.0,
            "logon_events_clean_zscore": np.nan,
            "logon_events_change_7d": np.nan,
            "file_events": 1,
            "unique_files": 1,
            "unique_file_extensions": 1,
            "executable_files": 0,
            "archive_files": 0,
            "file_events_clean_zscore": np.nan,
            "file_events_change_7d": np.nan,
            "device_events": 1,
            "device_pc_count": 1,
            "device_connects": 1,
            "connect_events": 1,
            "disconnect_events": 0,
            "device_events_clean_zscore": np.nan,
            "device_events_change_7d": np.nan,
        }])
        login_res = score_login_features(row, max_score=CERT_LOGIN_MAX_SCORE, fillna_zero=False)
        file_res = score_file_features(row, fillna_zero=False)
        device_res = score_device_features(row, fillna_zero=False)

        self.assertEqual(login_res.iloc[0]["login_agent_status"], "NO_LOGIN_EVIDENCE")
        self.assertEqual(float(login_res.iloc[0]["login_agent_score"]), 0.0)
        self.assertEqual(file_res.iloc[0]["file_agent_status"], "NO_FILE_EVIDENCE")
        self.assertEqual(float(file_res.iloc[0]["file_agent_score"]), 0.0)
        self.assertEqual(device_res.iloc[0]["device_agent_status"], "NO_DEVICE_EVIDENCE")
        self.assertEqual(float(device_res.iloc[0]["device_agent_score"]), 0.0)

    def test_all_five_extracted_scorers_handle_sample_rows(self):
        sample = pd.DataFrame([{
            "user": "TEST",
            "day": pd.Timestamp("2026-12-18"),
            "logon_events": 8,
            "total_logon_events": 8,
            "logon_pc_count": 2,
            "logon_logins": 8,
            "logon_logoffs": 0,
            "unique_logon_pcs": 2,
            "after_hours_logons": 5,
            "weekend_logons": 0,
            "after_hours_logon_ratio": 0.625,
            "logon_events_prev7_mean": 1.0,
            "logon_events_change_7d": 7.0,
            "logon_events_clean_zscore": 3.5,
            "file_events": 12,
            "file_pc_count": 1,
            "unique_files": 7,
            "unique_file_extensions": 3,
            "executable_files": 2,
            "archive_files": 1,
            "file_events_prev7_mean": 2.0,
            "file_events_change_7d": 5.0,
            "file_events_clean_zscore": 3.2,
            "device_events": 10,
            "device_pc_count": 2,
            "device_connects": 6,
            "device_disconnects": 4,
            "connect_events": 6,
            "disconnect_events": 4,
            "connect_disconnect_ratio": 1.5,
            "device_activity_ratio": 0.3,
            "device_events_prev7_mean": 1.0,
            "device_events_change_7d": 9.0,
            "device_events_clean_zscore": 3.8,
            "total_activity_clean_zscore": 3.6,
            "emails_sent_clean_zscore": np.nan,
            "web_visits_clean_zscore": np.nan,
            "clean_behavior_deviation": 3.5,
            "web_visits": 100,
            "unique_urls": 40,
            "unique_domains": 15,
            "high_web_days_prev7": 4,
            "high_web_days_prev14": 6,
            "network_persistence_ratio": 0.5,
            "web_visits_prev7_mean": 20,
            "web_visits_prev14_mean": 20,
            "unique_urls_prev7_mean": 10,
            "unique_domains_prev7_mean": 5,
            "personal_web_ratio": 2.5,
            "personal_url_ratio": 2.0,
            "personal_domain_ratio": 2.0,
        }])

        l_out = score_login_features(sample, max_score=CERT_LOGIN_MAX_SCORE)
        f_out = score_file_features(sample)
        d_out = score_device_features(sample)
        n_out = score_network_features(sample, max_raw_score=20.0)
        r_out = score_rule_features(
            sample,
            fillna_zero=False,
            available_primary_rules=[
                "rule_high_activity",
                "rule_unusual_logon",
                "rule_unusual_device",
                "rule_unusual_file",
                "rule_behavior_deviation",
            ],
        )

        self.assertEqual(l_out.iloc[0]["login_agent_status"], "STRONG_EVIDENCE")
        self.assertEqual(f_out.iloc[0]["file_agent_status"], "STRONG_FILE_EVIDENCE")
        self.assertEqual(d_out.iloc[0]["device_agent_status"], "STRONG_DEVICE_EVIDENCE")
        self.assertEqual(n_out.iloc[0]["network_v2_status"], "STRONG_NETWORK_V2_EVIDENCE")
        self.assertTrue(bool(r_out.iloc[0]["rule_triggered"]))
        self.assertEqual(r_out.iloc[0]["threat_level"], "HIGH")

    def test_supervisor_fusion_excludes_unavailable_network_and_reports_no_ml(self):
        events = []
        for day_num in (14, 15, 16, 17):
            events.append({
                "event_id": day_num,
                "event_timestamp": datetime(2026, 12, day_num, 5, 0, tzinfo=timezone.utc),
                "host_name": "HOST-A",
                "user_name": "USER",
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "details": {},
            })
        # Spike on 2026-12-18 IST
        for i in range(6):
            events.append({
                "event_id": 100 + i,
                "event_timestamp": datetime(2026, 12, 18, 5, i, tzinfo=timezone.utc),
                "host_name": "HOST-A",
                "user_name": "USER",
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "details": {},
            })
        features = aggregate_live_user_day_features(events, user_label="USER")
        compatible, missing = check_live_network_compatibility(features.iloc[-1].to_dict())
        self.assertFalse(compatible)
        self.assertIn("web_visits", missing)

        res = evaluate_live_domain_agents(
            features,
            daily_live_rule_scores={"2026-12-18": {"max_score": 25.0, "assessed_events": 1}},
            unattributed_network={"total_unattributed_30d": 500, "blocked_count_30d": 480, "permitted_count_30d": 20},
        )
        self.assertEqual(res["domain_sources"]["network"]["status"], "UNAVAILABLE FOR LIVE DATA")
        sup = res["live_supervisor_assessment"]
        self.assertTrue(sup["available"])
        self.assertEqual(sup["ml_models_available"], 0)
        self.assertEqual(sup["model_inference_status"], "NOT_AVAILABLE_LIVE")
        self.assertIn("rule", sup["component_scores"])
        self.assertIn("login", sup["component_scores"])
        # file & device had 0 events -> excluded, not scored as 0
        self.assertNotIn("file", sup["component_scores"])
        self.assertNotIn("device", sup["component_scores"])
        self.assertNotIn("network", sup["component_scores"])
        # Reweighted sum of rule (25*0.40) and login (score*0.15) over 0.55
        login_score = sup["component_scores"]["login"]["score"]
        expected = round((25.0 * 0.40 + login_score * 0.15) / 0.55, 2)
        self.assertEqual(sup["score"], expected)
        self.assertIn(sup["risk_level"], ("LOW", "MEDIUM", "HIGH"))
        self.assertIn(sup["priority"], ("P1", "P2", "P3"))

    def test_historical_cert_scorers_match_approved_outputs(self):
        # Verify extracted domain scorers reproduce exact outputs from approved parquet files
        import gc
        import pyarrow.parquet as pq

        def _read_sample(filename: str, columns: list[str] | None = None) -> pd.DataFrame:
            pf = pq.ParquetFile(PROJECT_ROOT / "data" / "outputs" / filename)
            return pf.read_row_group(0, columns=columns).to_pandas().head(25)

        login_cols = [
            "user", "day", "logon_events", "logon_pc_count", "logon_logins",
            "logon_logoffs", "logon_events_clean_zscore", "logon_events_prev7_mean",
            "logon_events_change_7d", "temporal_change_count", "temporal_change_score",
            "persistent_behavior_flag", "after_hours_logons", "weekend_logons",
            "unique_logon_pcs", "total_logon_events", "after_hours_logon_ratio",
            "login_agent_score", "login_agent_status",
        ]
        login_approved = _read_sample("login_agent_results.parquet", columns=login_cols)
        login_recomputed = score_login_features(
            login_approved.drop(columns=["login_agent_score", "login_agent_status"]),
            max_score=CERT_LOGIN_MAX_SCORE,
            fillna_zero=True,
        )
        pd.testing.assert_series_equal(
            login_recomputed["login_agent_status"],
            login_approved["login_agent_status"],
            check_names=False,
        )
        self.assertTrue(
            np.allclose(login_recomputed["login_agent_score"], login_approved["login_agent_score"])
        )

        file_cols = [
            "user", "day", "file_events", "file_pc_count", "unique_files",
            "unique_file_extensions", "executable_files", "archive_files",
            "file_events_prev7_mean", "file_events_change_7d",
            "temporal_change_count", "temporal_change_score",
            "file_behavioral_anomaly_signal", "file_agent_score", "file_agent_status",
        ]
        file_approved = _read_sample("file_agent_v2_results.parquet", columns=file_cols)
        file_inputs = file_approved.drop(
            columns=["file_behavioral_anomaly_signal", "file_agent_score", "file_agent_status"]
        ).copy()
        no_z = file_approved["file_behavioral_anomaly_signal"] == 0
        file_inputs["file_events_clean_zscore"] = 0.0
        file_recomputed = score_file_features(file_inputs.loc[no_z], fillna_zero=True)
        pd.testing.assert_series_equal(
            file_recomputed["file_agent_status"].reset_index(drop=True),
            file_approved.loc[no_z, "file_agent_status"].reset_index(drop=True),
            check_names=False,
        )
        self.assertTrue(
            np.allclose(file_recomputed["file_agent_score"], file_approved.loc[no_z, "file_agent_score"])
        )

        device_cols = [
            "user", "day", "device_events", "device_pc_count", "device_connects",
            "device_disconnects", "device_activity_ratio", "device_events_clean_zscore",
            "clean_behavior_deviation", "device_events_prev7_mean", "device_events_change_7d",
            "temporal_change_count", "temporal_change_score", "persistent_behavior_flag",
            "connect_events", "disconnect_events", "connect_disconnect_ratio",
            "device_agent_score", "device_agent_status",
        ]
        device_approved = _read_sample("device_agent_results.parquet", columns=device_cols)
        device_recomputed = score_device_features(
            device_approved.drop(columns=["device_agent_score", "device_agent_status"]),
            fillna_zero=True,
        )
        pd.testing.assert_series_equal(
            device_recomputed["device_agent_status"],
            device_approved["device_agent_status"],
            check_names=False,
        )
        self.assertTrue(
            np.allclose(device_recomputed["device_agent_score"], device_approved["device_agent_score"])
        )
        del login_approved, login_recomputed, file_approved, file_inputs, file_recomputed, device_approved, device_recomputed
        gc.collect()


if __name__ == "__main__":
    unittest.main()
