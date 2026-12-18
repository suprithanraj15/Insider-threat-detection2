import unittest
from unittest.mock import patch

from src.api.main import (
    _collector_run_summary,
    _drain_processor_batches,
    list_live_events,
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


class TestLiveFileActivity(unittest.TestCase):
    def test_file_activity_filter_includes_unprocessed_windows_object_events(self):
        connection = FakeConnection([])
        with patch("src.api.main.psycopg.connect", return_value=connection):
            result = list_live_events(
                limit=25,
                event_category="FILE_ACTIVITY",
            )

        self.assertIn("p.event_category = %s", connection.query)
        self.assertIn("e.event_code IN ('4663', '4656')", connection.query)
        self.assertIn("ass.extracted_evidence", connection.query)
        self.assertEqual(connection.params, ["FILE_ACTIVITY", 25])
        self.assertEqual(result["count"], 0)

    def test_device_activity_filter_limits_results_to_classified_device_events(self):
        connection = FakeConnection([])
        with patch("src.api.main.psycopg.connect", return_value=connection):
            result = list_live_events(
                limit=25,
                event_category="DEVICE_ACTIVITY",
            )

        self.assertIn("WHERE p.event_category = %s", connection.query)
        self.assertNotIn("e.event_code IN ('4663', '4656')", connection.query)
        self.assertEqual(connection.params, ["DEVICE_ACTIVITY", 25])
        self.assertEqual(result["count"], 0)

    def test_device_network_and_login_activity_filters_are_supported(self):
        for category in (
            "NETWORK_CONNECTION",
            "NETWORK_BLOCKED",
            "LOGON_SUCCESS",
            "LOGON_FAILURE",
        ):
            connection = FakeConnection([])
            with self.subTest(category=category):
                with patch("src.api.main.psycopg.connect", return_value=connection):
                    result = list_live_events(limit=25, event_category=category)

                self.assertIn("WHERE p.event_category = %s", connection.query)
                self.assertEqual(connection.params, [category, 25])
                self.assertEqual(result["count"], 0)

    def test_collector_summary_reports_security_permission_skip(self):
        result = _collector_run_summary(
            0,
            "[Security] SKIPPED - requires elevation (run as Administrator)",
            "",
        )

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["security_channel"], "requires_admin")
        self.assertIn("not elevated", result["message"])

    def test_collector_summary_reports_collected_events(self):
        result = _collector_run_summary(
            0,
            "[Security] ACTIVE - audited file access events\nCollected 11 new event(s)",
            "",
        )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["security_channel"], "active")
        self.assertEqual(result["new_events_collected"], 11)

    def test_collection_drains_multiple_processor_batches(self):
        batches = iter((100, 100, 23))

        processed, reached_limit = _drain_processor_batches(
            None,
            lambda _connection: next(batches),
            batch_size=100,
        )

        self.assertEqual(processed, 223)
        self.assertFalse(reached_limit)

    def test_collection_bounds_processor_batch_drain(self):
        processed, reached_limit = _drain_processor_batches(
            None,
            lambda _connection: 100,
            batch_size=100,
            max_batches=3,
        )

        self.assertEqual(processed, 300)
        self.assertTrue(reached_limit)


if __name__ == "__main__":
    unittest.main()
