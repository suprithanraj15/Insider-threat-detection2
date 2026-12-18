import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from src.api.admin_api import (
    UpdateEmployeeRequest,
    _compose_employee_agents,
    _employee_event_identifier,
    _live_agent_source,
    update_employee,
)
from src.integration import agent_findings


def _historical_frame(key, finding):
    rows = {
        "rule": {
            "final_rule_score": [82.0, 0.0],
            "final_threat_level": ["HIGH", "NORMAL"],
            "final_rule_triggered": [finding, False],
            "triggered_rules": ["after-hours login", "No rules triggered"],
        },
        "login": {
            "login_agent_score": [72.0, 0.0],
            "login_agent_status": ["STRONG_EVIDENCE" if finding else "NO_LOGIN_EVIDENCE", "NO_LOGIN_EVIDENCE"],
            "login_evidence_count": [2 if finding else 0, 0],
            "login_explanation": ["after-hours login", "No login evidence"],
        },
        "file": {
            "file_agent_score": [64.0, 0.0],
            "file_agent_status": ["MODERATE_FILE_EVIDENCE" if finding else "NO_FILE_EVIDENCE", "NO_FILE_EVIDENCE"],
            "file_evidence_count": [1 if finding else 0, 0],
            "file_explanation": ["file activity change", "No file evidence"],
        },
        "device": {
            "device_agent_score": [58.0, 0.0],
            "device_agent_status": ["WEAK_DEVICE_EVIDENCE" if finding else "NO_DEVICE_EVIDENCE", "NO_DEVICE_EVIDENCE"],
            "device_evidence_count": [1 if finding else 0, 0],
            "device_explanation": ["device activity", "No device evidence"],
        },
        "network": {
            "network_v2_score": [51.0, 0.0],
            "network_v2_status": ["MODERATE_NETWORK_V2_EVIDENCE" if finding else "NO_NETWORK_EVIDENCE", "NO_NETWORK_EVIDENCE"],
            "network_v2_evidence_count": [1 if finding else 0, 0],
            "v2_web_anomaly": [finding, False],
            "v2_strong_web_anomaly": [False, False],
            "v2_high_web_activity": [False, False],
            "v2_network_intensity": [False, False],
            "v2_url_diversity": [False, False],
            "v2_domain_diversity": [False, False],
            "v2_persistent_activity": [False, False],
            "v2_strong_persistent_activity": [False, False],
            "v2_persistent_activity_14d": [False, False],
            "v2_current_past_agreement": [False, False],
            "v2_strong_persistence_agreement": [False, False],
            "v2_personal_web_increase": [False, False],
            "v2_strong_personal_web_increase": [False, False],
            "v2_personal_diversity_change": [False, False],
            "v2_temporal_change": [False, False],
            "v2_strong_temporal_change": [False, False],
            "v2_behavior_change_agreement": [False, False],
        },
    }[key]
    return pd.DataFrame({
        "user": ["aab0224", "OTHER001"],
        "day": pd.to_datetime(["2011-05-16", "2011-05-16"]),
        **rows,
    })


class TestHistoricalAgentFindings(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp_dir.name)
        for spec in agent_findings.AGENT_OUTPUTS.values():
            (self.output_dir / spec["filename"]).touch()
        agent_findings._read_agent_output.cache_clear()

    def tearDown(self):
        agent_findings._read_agent_output.cache_clear()
        self.temp_dir.cleanup()

    def _read_frames(self, finding):
        frames = {
            key: _historical_frame(key, finding)
            for key in agent_findings.AGENT_OUTPUTS
        }
        key_by_filename = {
            spec["filename"]: key
            for key, spec in agent_findings.AGENT_OUTPUTS.items()
        }

        def read_output(path, columns, modified_ns):
            del modified_ns
            return frames[key_by_filename[Path(path).name]][list(columns)]

        return read_output

    def test_explicit_cert_id_returns_only_its_historical_findings_per_agent(self):
        with patch.object(agent_findings, "_read_agent_output", side_effect=self._read_frames(True)):
            results = agent_findings.get_historical_agent_findings(
                "AAB0224",
                self.output_dir,
            )

        self.assertEqual(set(results), set(agent_findings.AGENT_OUTPUTS))
        for result in results.values():
            self.assertEqual(result["status"], "HISTORICAL ONLY")
            self.assertEqual(result["finding_count"], 1)
            self.assertEqual(result["record_count"], 1)
            self.assertEqual(result["date_range"], {"start": "2011-05-16", "end": "2011-05-16"})
            self.assertEqual(result["findings"][0]["date"], "2011-05-16")

    def test_matching_user_with_no_agent_evidence_is_no_results(self):
        with patch.object(agent_findings, "_read_agent_output", side_effect=self._read_frames(False)):
            results = agent_findings.get_historical_agent_findings(
                "AAB0224",
                self.output_dir,
            )

        self.assertEqual(
            {result["status"] for result in results.values()},
            {"NO RESULTS"},
        )
        self.assertTrue(all(result["finding_count"] == 0 for result in results.values()))

    def test_missing_cert_mapping_does_not_read_or_guess_from_another_identifier(self):
        with patch.object(agent_findings, "_read_agent_output") as read_output:
            results = agent_findings.get_historical_agent_findings(None, self.output_dir)

        read_output.assert_not_called()
        self.assertEqual(
            {result["status"] for result in results.values()},
            {"NO MATCHING USER"},
        )
        self.assertTrue(all(result["finding_count"] is None for result in results.values()))

    def test_missing_output_is_reported_as_processing_error(self):
        for path in self.output_dir.iterdir():
            path.unlink()

        results = agent_findings.get_historical_agent_findings(
            "AAB0224",
            self.output_dir,
        )

        self.assertEqual(results["login"]["status"], "PROCESSING ERROR")
        self.assertIn("login_agent_results.parquet", results["login"]["reason"])

    def test_live_and_historical_sources_are_not_mislabeled_or_joined_by_employee_id(self):
        historical = agent_findings.get_historical_agent_findings(None, self.output_dir)
        agents = _compose_employee_agents(
            historical,
            monitoring_linked=True,
            rule_source={
                "classification": "LIVE WINDOWS DATA",
                "status": "AVAILABLE",
                "source": "Live Windows Rule-Based Risk Engine",
                "finding_count": 1,
                "findings": [{"risk_score": 40.0}],
            },
            observed_event_counts={"login": 3, "file": 4, "device": 5, "network": 0},
        )

        self.assertEqual(agents["rule"]["status"], "AVAILABLE")
        self.assertEqual(
            agents["rule"]["sources"][1]["status"],
            "NO MATCHING USER",
        )
        self.assertEqual(
            agents["login"]["status"],
            "NOT IMPLEMENTED FOR LIVE DATA",
        )
        self.assertEqual(
            agents["login"]["sources"][0]["observed_event_count"],
            3,
        )
        self.assertEqual(
            _employee_event_identifier({
                "employee_id": "002",
                "cert_user_id": "AAB0224",
                "monitored_username": None,
            }),
            None,
        )

    def test_running_live_agent_with_no_findings_is_not_reported_as_unimplemented(self):
        historical = agent_findings.get_historical_agent_findings(None, self.output_dir)
        agents = _compose_employee_agents(
            historical,
            monitoring_linked=True,
            rule_source={
                "classification": "LIVE WINDOWS DATA",
                "status": "NO RESULTS",
                "source": "Live Windows Rule-Based Risk Engine",
                "finding_count": 0,
                "findings": [],
            },
            observed_event_counts={},
        )

        self.assertEqual(agents["rule"]["status"], "NO RESULTS")

    def test_explicit_cert_mapping_can_be_saved_with_admin_audit(self):
        class FakeConnection:
            def __init__(self):
                self.queries = []

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def execute(self, query, params):
                self.queries.append((query, params))
                return self

            def fetchone(self):
                return {"user_id": 2}

            def commit(self):
                pass

        connection = FakeConnection()
        with patch("src.api.admin_api.db", return_value=connection):
            result = update_employee(
                user_id=2,
                body=UpdateEmployeeRequest(cert_user_id=" AAB0224 "),
                current_user={"user_id": 1, "role": "admin"},
            )

        update_query, update_params = connection.queries[0]
        self.assertIn("cert_user_id = %s", update_query)
        self.assertEqual(update_params, ["AAB0224", 2])
        self.assertEqual(connection.queries[1][1][1], "UPDATE_EMPLOYEE")
        self.assertEqual(result["fields_changed"], ["cert_user_id"])

    def test_network_finding_includes_factual_description_and_risk_engine_priority(self):
        risk_df = pd.DataFrame({
            "user": ["AAB0224"],
            "day": pd.to_datetime(["2011-05-16"]),
            "risk_level": ["MEDIUM"],
            "alert_priority": ["P2"],
        })
        risk_path = self.output_dir / "risk_engine_results.parquet"
        risk_df.to_parquet(risk_path, index=False)
        agent_findings._read_optional_output.cache_clear()

        with patch.object(agent_findings, "_read_agent_output", side_effect=self._read_frames(True)):
            results = agent_findings.get_historical_agent_findings("AAB0224", self.output_dir)

        net_finding = results["network"]["findings"][0]
        self.assertEqual(net_finding["score"], 51.0)
        self.assertEqual(net_finding["status"], "MODERATE_NETWORK_V2_EVIDENCE")
        self.assertEqual(net_finding["risk_level"], "MEDIUM")
        self.assertEqual(net_finding["priority"], "P2")
        self.assertIn("web anomaly", net_finding["description"])

    def test_historical_risk_profile_returns_distribution_and_trend(self):
        sup_df = pd.DataFrame({
            "user": ["AAB0224", "AAB0224", "OTHER001"],
            "day": pd.to_datetime(["2011-05-15", "2011-05-16", "2011-05-16"]),
            "existing_agent_score": [10.0, 32.0, 5.0],
            "ml_model_score": [12.0, 48.0, None],
            "ml_models_available": [1, 2, 0],
            "scoring_mode": ["HYBRID", "HYBRID", "AGENT_ONLY"],
            "supervisor_risk_score": [11.0, 40.0, 5.0],
            "supervisor_threat_level": ["LOW", "MEDIUM", "LOW"],
            "supervisor_prediction": [0, 1, 0],
        })
        sup_df.to_parquet(self.output_dir / "supervisor_agent_results.parquet", index=False)
        risk_df = pd.DataFrame({
            "user": ["AAB0224", "AAB0224"],
            "day": pd.to_datetime(["2011-05-15", "2011-05-16"]),
            "risk_level": ["LOW", "MEDIUM"],
            "alert_priority": ["P3", "P2"],
        })
        risk_df.to_parquet(self.output_dir / "risk_engine_results.parquet", index=False)
        agent_findings._read_optional_output.cache_clear()

        profile = agent_findings.get_historical_risk_profile("AAB0224", self.output_dir)
        self.assertTrue(profile["available"])
        self.assertEqual(profile["record_count"], 2)
        self.assertEqual(profile["risk_distribution"], {"HIGH": 0, "MEDIUM": 1, "LOW": 1})
        self.assertEqual(profile["latest"]["score"], 40.0)
        self.assertEqual(profile["latest"]["priority"], "P2")
        self.assertEqual(len(profile["risk_trend"]), 2)

        unmapped = agent_findings.get_historical_risk_profile(None, self.output_dir)
        self.assertFalse(unmapped["available"])

    def test_live_network_source_preserves_telemetry_without_default_score(self):
        live_net = _live_agent_source(
            "network",
            observed_event_count=0,
            network_telemetry={
                "attributed_count_30d": 0,
                "unattributed_system_count": 14588,
                "attributed_samples": [],
            },
        )
        self.assertEqual(live_net["status"], "NOT IMPLEMENTED FOR LIVE DATA")
        self.assertIn("14,588 unattributed", live_net["reason"])
        self.assertEqual(live_net["findings"], [])

        attributed_net = _live_agent_source(
            "network",
            observed_event_count=1,
            network_telemetry={
                "attributed_count_30d": 1,
                "unattributed_system_count": 0,
                "attributed_samples": [{
                    "timestamp": "2026-12-18T10:00:00+05:30",
                    "score": None,
                    "risk_level": None,
                    "priority": None,
                    "status": "TELEMETRY_ONLY",
                    "description": "BLOCKED · svchost.exe",
                    "evidence": {"destination_port": "443"},
                }],
            },
        )
        self.assertEqual(len(attributed_net["findings"]), 1)
        self.assertIsNone(attributed_net["findings"][0]["score"])
        self.assertIsNone(attributed_net["findings"][0]["priority"])


if __name__ == "__main__":
    unittest.main()
