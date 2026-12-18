import unittest

from src.live_processor.event_processor import classify_event


class TestLiveNetworkTelemetry(unittest.TestCase):
    def _event(self, code):
        return {
            "event_code": code,
            "event_source": "Microsoft-Windows-Security-Auditing",
            "host_name": "test-host",
            "user_name": None,
            "details": {
                "process_id": "1234",
                "application": r"\Device\HarddiskVolume1\app.exe",
                "source_address": "192.0.2.10",
                "source_port": "54321",
                "destination_address": "198.51.100.20",
                "destination_port": "443",
                "protocol": "6",
            },
        }

    def test_allowed_connection_is_telemetry_not_review_signal(self):
        result = classify_event(self._event("5156"))

        self.assertEqual(result["event_category"], "NETWORK_CONNECTION")
        self.assertEqual(result["signal_status"], "UNCLASSIFIED")
        self.assertIn("risk scoring is not configured", result["classification_reason"])

    def test_blocked_connection_is_telemetry_not_review_signal(self):
        result = classify_event(self._event("5157"))

        self.assertEqual(result["event_category"], "NETWORK_BLOCKED")
        self.assertEqual(result["signal_status"], "UNCLASSIFIED")
        evidence = result["network_evidence"]
        self.assertEqual(evidence["source_address"], "192.0.2.10")
        self.assertEqual(evidence["destination_address"], "198.51.100.20")
        self.assertEqual(evidence["destination_port"], "443")
        self.assertEqual(evidence["protocol"], "6")
