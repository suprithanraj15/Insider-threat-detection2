import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from src.api.employee_api import (
    employee_device_network_events,
    employee_incidents,
    employee_incident_detail,
    employee_login_events,
    employee_notifications,
    employee_stats,
)


class FakeConnection:
    def __init__(self, rows):
        self.rows = rows
        self.query = None
        self.params = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.query = query
        self.params = params
        return self

    def fetchall(self):
        return self.rows


class TestEmployeeLoginEvents(unittest.TestCase):
    def test_live_events_are_scoped_to_authenticated_employee(self):
        timestamp = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "event_id": 41,
                "event_timestamp": timestamp,
                "host_name": "EMPLOYEE-PC",
                "event_code": "4624",
                "event_source": "Microsoft-Windows-Security-Auditing",
            },
            {
                "event_id": 40,
                "event_timestamp": timestamp,
                "host_name": "EMPLOYEE-PC",
                "event_code": "4625",
                "event_source": "Microsoft-Windows-Security-Auditing",
            },
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_login_events(
                limit=150,
                current_user={
                    "account_type": "live",
                    "monitored_username": r"DOMAIN\employee",
                },
            )

        self.assertIn("LOWER(SPLIT_PART(user_name, CHR(92), 2))", connection.query)
        self.assertEqual(
            connection.params,
            (r"DOMAIN\employee", "employee", 100),
        )
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["events"][0]["result"], "Successful login")
        self.assertEqual(result["events"][1]["result"], "Failed login")
        self.assertEqual(result["events"][0]["event_timestamp"], timestamp.isoformat())

    def test_cert_account_uses_historical_login_agent_data(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_login_events(
                current_user={
                    "account_type": "cert",
                    "cert_user_id": "CERT001",
                },
            )

        db.assert_not_called()
        self.assertEqual(result["events"], [])
        self.assertIn("Historical Analysis", result["note"])

    def test_unlinked_live_account_does_not_query_events(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_login_events(
                current_user={"account_type": "live"},
            )

        db.assert_not_called()
        self.assertEqual(result["events"], [])
        self.assertIn("No monitored Windows username", result["note"])


class TestEmployeeNotifications(unittest.TestCase):
    def test_resolution_notice_is_scoped_and_excludes_internal_notes(self):
        resolved_at = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "investigation_id": 88,
                "alert_id": 17,
                "risk_level": "MEDIUM",
                "incident_type": "LOGON_FAILURE",
                "event_code": "4625",
                "resolution_decision": "Confirmed legitimate",
                "employee_visible_comment": "This login was verified.",
                "resolved_at": resolved_at,
                "resolved_by": "Security Admin",
            },
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_notifications(
                limit=200,
                current_user={
                    "account_type": "live",
                    "monitored_username": r"DOMAIN\employee",
                },
            )

        self.assertIn("LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))", connection.query)
        self.assertIn("ii.new_status = 'RESOLVED'", connection.query)
        self.assertIn("NULLIF(BTRIM(ii.employee_visible_comment)", connection.query)
        self.assertNotIn("internal_notes", connection.query)
        self.assertEqual(connection.params, (r"DOMAIN\employee", "employee", 100))
        notification = result["notifications"][0]
        self.assertEqual(notification["notification_id"], 88)
        self.assertEqual(notification["alert_id"], 17)
        self.assertEqual(notification["message"], "This login was verified.")
        self.assertEqual(notification["resolved_by"], "Security Admin")
        self.assertEqual(notification["resolved_at"], resolved_at.isoformat())
        self.assertNotIn("internal_notes", notification)

    def test_resolution_notice_falls_back_to_decision_when_comment_missing(self):
        connection = FakeConnection([
            {
                "investigation_id": 89,
                "alert_id": 18,
                "risk_level": "HIGH",
                "incident_type": "SERVICE_INSTALLED",
                "event_code": "7045",
                "resolution_decision": "False positive",
                "employee_visible_comment": None,
                "resolved_at": None,
                "resolved_by": None,
            },
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_notifications(
                current_user={
                    "account_type": "live",
                    "monitored_username": "employee",
                },
            )

        notification = result["notifications"][0]
        self.assertEqual(notification["message"], "Resolution decision: False positive.")
        self.assertEqual(notification["resolved_by"], "Security Team")
        self.assertIsNone(notification["resolved_at"])


class TestEmployeeFileEvents(unittest.TestCase):
    def test_file_events_match_domain_qualified_user_and_return_scoped_fields(self):
        timestamp = datetime(2026, 11, 13, 17, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "event_id": 91,
                "event_timestamp": timestamp,
                "host_name": "EMPLOYEE-PC",
                "user_name": r"DOMAIN\employee",
                "event_code": "4663",
                "details": {"file_path": r"C:\Users\employee\Downloads\file.zip"},
                "processed_at": timestamp,
                "event_category": "FILE_ACTIVITY",
                "risk_score": 35.0,
                "risk_level": "MEDIUM",
                "extracted_evidence": {
                    "file_path": r"C:\Users\employee\Downloads\file.zip",
                    "file_operation": "DOWNLOADED",
                },
            },
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            from src.api.employee_api import employee_file_events

            result = employee_file_events(
                limit=150,
                current_user={
                    "account_type": "live",
                    "monitored_username": "employee",
                },
            )

        self.assertIn("event_category = 'FILE_ACTIVITY'", connection.query)
        self.assertIn("SPLIT_PART(e.user_name, CHR(92), 2)", connection.query)
        self.assertEqual(connection.params, ("employee", "employee", 100))
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["events"][0]["operation"], "DOWNLOADED")
        self.assertEqual(result["events"][0]["risk_level"], "MEDIUM")
        self.assertNotIn("internal_notes", result["events"][0])

    def test_cert_account_does_not_query_live_file_events(self):
        with patch("src.api.employee_api.db") as db:
            from src.api.employee_api import employee_file_events

            result = employee_file_events(
                current_user={
                    "account_type": "cert",
                    "cert_user_id": "CERT001",
                },
            )

        db.assert_not_called()
        self.assertEqual(result["events"], [])
        self.assertIn("Historical Analysis", result["note"])


class TestEmployeeMetricReconciliation(unittest.TestCase):
    def test_alert_and_tracked_incident_counts_are_separate(self):
        class StatsConnection(FakeConnection):
            def __init__(self):
                super().__init__([])
                self.calls = []

            def execute(self, query, params):
                self.calls.append((query, params))
                return self

            def fetchone(self):
                if len(self.calls) == 1:
                    return {
                        "total": 709,
                        "open": 697,
                        "investigating": 2,
                        "resolved": 10,
                        "high": 5,
                        "medium": 300,
                        "low": 404,
                    }
                return {
                    "total": 12,
                    "open": 3,
                    "investigating": 2,
                    "resolved": 7,
                }

        connection = StatsConnection()
        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_stats(
                current_user={
                    "account_type": "live",
                    "monitored_username": r"DOMAIN\USER",
                }
            )

        self.assertEqual(result["total_alerts"], 709)
        self.assertEqual(result["open_alerts"], 697)
        self.assertEqual(result["active_threats"], 699)
        self.assertEqual(result["total_incidents"], 12)
        self.assertEqual(result["open_incidents"], 3)
        self.assertEqual(result["investigating_incidents"], 2)
        self.assertEqual(result["resolved_incidents"], 7)
        self.assertIn("incident_investigations", connection.calls[1][0])

    def test_unlinked_employee_has_no_invented_counts(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_stats(
                current_user={"account_type": "live"},
            )

        db.assert_not_called()
        self.assertEqual(result["total_alerts"], 0)
        self.assertEqual(result["total_incidents"], 0)
        self.assertEqual(result["active_threats"], 0)


class TestEmployeeIncidentIsolation(unittest.TestCase):
    def test_incident_list_is_scoped_to_authenticated_windows_identity(self):
        timestamp = datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "alert_id": 41,
                "event_id": 90,
                "user_name": r"DOMAIN\employee",
                "detected_at": timestamp,
                "risk_score": 35.0,
                "risk_level": "MEDIUM",
                "priority": "P2",
                "explanation": "Review this employee alert.",
                "recommended_action": "Investigate.",
                "status": "OPEN",
                "resolution_decision": None,
                "employee_visible_comment": None,
                "resolved_at": None,
                "resolved_by": None,
                "event_category": "FILE_ACTIVITY",
                "host_name": "EMPLOYEE-PC",
                "event_code": "4663",
                "event_timestamp": timestamp,
            }
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_incidents(
                limit=50,
                current_user={
                    "account_type": "live",
                    "monitored_username": r"DOMAIN\employee",
                },
            )

        self.assertIn("LOWER(SPLIT_PART(sa.user_name, CHR(92), 2))", connection.query)
        self.assertEqual(connection.params, [r"DOMAIN\employee", "employee", 50])
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["incidents"][0]["alert_id"], 41)

    def test_unlinked_employee_does_not_query_incidents(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_incidents(
                current_user={"account_type": "live"},
            )

        db.assert_not_called()
        self.assertEqual(result["incidents"], [])
        self.assertIn("No monitoring identifier", result["note"])


class TestEmployeeDeviceNetworkEvents(unittest.TestCase):
    def test_activity_is_scoped_to_authenticated_employee(self):
        timestamp = datetime(2026, 11, 13, 17, 0, tzinfo=timezone.utc)
        connection = FakeConnection([
            {
                "event_id": 121,
                "event_timestamp": timestamp,
                "host_name": "EMPLOYEE-PC",
                "user_name": "employee",
                "event_code": "6416",
                "event_category": "DEVICE_ACTIVITY",
                "details": {"device_description": "USB storage"},
                "extracted_evidence": {"device_action": "Recognized"},
                "risk_score": 15.0,
                "risk_level": "LOW",
            },
            {
                "event_id": 120,
                "event_timestamp": timestamp,
                "host_name": "EMPLOYEE-PC",
                "user_name": "employee",
                "event_code": "5156",
                "event_category": "NETWORK_CONNECTION",
                "details": {
                    "application": "browser.exe",
                    "source_address": "192.0.2.10",
                    "destination_address": "198.51.100.4",
                    "unrelated_field": "not returned",
                },
                "extracted_evidence": None,
                "risk_score": None,
                "risk_level": None,
            },
        ])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_device_network_events(
                limit=150,
                current_user={
                    "account_type": "live",
                    "monitored_username": r"DOMAIN\employee",
                },
            )

        self.assertIn("'DEVICE_ACTIVITY'", connection.query)
        self.assertIn("'NETWORK_CONNECTION'", connection.query)
        self.assertIn("'NETWORK_BLOCKED'", connection.query)
        self.assertIn("LOWER(SPLIT_PART(e.user_name, CHR(92), 2))", connection.query)
        self.assertEqual(connection.params, (r"DOMAIN\employee", "employee", 100))
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["events"][0]["details"]["device_action"], "Recognized")
        self.assertEqual(result["events"][1]["details"]["application"], "browser.exe")
        self.assertNotIn("unrelated_field", result["events"][1]["details"])

    def test_unattributed_activity_is_not_claimed_for_employee(self):
        connection = FakeConnection([])

        with patch("src.api.employee_api.db", return_value=connection):
            result = employee_device_network_events(
                current_user={
                    "account_type": "live",
                    "monitored_username": "employee",
                },
            )

        self.assertEqual(result["events"], [])
        self.assertIn("Events without a Windows account cannot be linked", result["note"])

    def test_cert_account_does_not_query_live_activity(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_device_network_events(
                current_user={"account_type": "cert", "cert_user_id": "CERT001"},
            )

        db.assert_not_called()
        self.assertEqual(result["events"], [])
        self.assertIn("Historical Analysis", result["note"])

    def test_unlinked_account_does_not_query_live_activity(self):
        with patch("src.api.employee_api.db") as db:
            result = employee_device_network_events(
                current_user={"account_type": "live"},
            )

        db.assert_not_called()
        self.assertEqual(result["events"], [])
        self.assertIn("No monitored Windows username", result["note"])


if __name__ == "__main__":
    unittest.main()
