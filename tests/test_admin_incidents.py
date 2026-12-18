import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from src.api.admin_api import admin_incidents, admin_stats


class FakeConnection:
    def __init__(self, rows):
        self.rows = rows
        self.query = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.query = query
        return self

    def fetchall(self):
        return self.rows


class TestAdminIncidents(unittest.TestCase):
    def test_latest_investigation_exposes_both_message_visibility_levels(self):
        resolved_at = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "alert_id": 17,
                "event_id": 41,
                "user_name": "employee",
                "detected_at": resolved_at,
                "risk_score": 35.0,
                "risk_level": "MEDIUM",
                "priority": "P2",
                "explanation": "File download after hours.",
                "recommended_action": "Review the download.",
                "status": "RESOLVED",
                "agent_evidence": {},
                "current_scoring_breakdown": None,
                "resolution_decision": None,
                "employee_visible_comment": "The download was reviewed.",
                "internal_notes": "Verified with the manager.",
                "resolved_at": resolved_at,
                "resolved_by": "Security Admin",
                "event_category": "FILE_ACTIVITY",
                "host_name": "EMPLOYEE-PC",
                "event_code": "4663",
                "event_timestamp": resolved_at,
            },
        ])

        with patch("src.api.admin_api.db", return_value=connection):
            result = admin_incidents(
                employee_id=None,
                risk_level=None,
                inc_status=None,
                limit=100,
                current_user={"user_id": 1, "role": "admin"},
            )

        self.assertIn("LEFT JOIN LATERAL", connection.query)
        incident = result["incidents"][0]
        self.assertEqual(incident["incident_type"], "FILE_ACTIVITY")
        self.assertEqual(
            incident["resolution"]["employee_comment"],
            "The download was reviewed.",
        )
        self.assertEqual(
            incident["resolution"]["internal_notes"],
            "Verified with the manager.",
        )
class TestAdminStats(unittest.TestCase):
    def test_alert_and_incident_counts_are_separate(self):
        class StatsConnection:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def execute(self, query):
                self.query = query
                return self

            def fetchone(self):
                return {
                    "live_employees": 2,
                    "cert_users": 0,
                    "total_active_users": 3,
                    "monitored_users": 2,
                    "total_live_events": 26011,
                    "total_alerts": 1051,
                    "open_alerts": 697,
                    "investigating_alerts": 2,
                    "resolved_alerts": 352,
                    "high_alerts": 5,
                    "medium_alerts": 300,
                    "low_alerts": 746,
                    "total_incidents": 4,
                    "open_incidents": 1,
                    "investigating_incidents": 1,
                    "resolved_incidents": 2,
                }

        connection = StatsConnection()
        with patch("src.api.admin_api.db", return_value=connection):
            result = admin_stats(current_user={"user_id": 1, "role": "admin"})

        self.assertEqual(result["total_alerts"], 1051)
        self.assertEqual(result["open_alerts"], 697)
        self.assertEqual(result["total_incidents"], 4)
        self.assertEqual(result["open_incidents"], 1)
        self.assertIn("incident_investigations", connection.query)


if __name__ == "__main__":
    unittest.main()
