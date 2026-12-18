import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from src.api.main import (
    _collector_channel_status,
    _pipeline_activity_status,
    _read_collector_heartbeat,
    system_channels,
)


class TestCollectorHeartbeat(unittest.TestCase):
    def test_missing_heartbeat_is_not_running(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = _read_collector_heartbeat(
                Path(temp_dir),
                "System",
                datetime.now(timezone.utc),
            )

        self.assertEqual(result["status"], "not_running")
        self.assertIsNone(result["last_seen"])

    def test_heartbeat_age_determines_polling_status(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as temp_dir:
            heartbeat = Path(temp_dir) / "System_heartbeat.txt"
            heartbeat.touch()

            for age_seconds, expected in (
                (10, "monitoring"),
                (60, "delayed"),
                (180, "stopped"),
            ):
                timestamp = (now - timedelta(seconds=age_seconds)).timestamp()
                os.utime(heartbeat, (timestamp, timestamp))
                with self.subTest(age_seconds=age_seconds):
                    result = _read_collector_heartbeat(Path(temp_dir), "System", now)
                    self.assertEqual(result["status"], expected)

    def test_channel_polling_is_separate_from_checkpoint_freshness(self):
        now = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as temp_dir:
            outputs = Path(temp_dir) / "data" / "outputs"
            outputs.mkdir(parents=True)

            checkpoint = outputs / "System_checkpoint.txt"
            checkpoint.write_text("100")
            checkpoint_time = (now - timedelta(minutes=10)).timestamp()
            os.utime(checkpoint, (checkpoint_time, checkpoint_time))

            heartbeat = outputs / "System_heartbeat.txt"
            heartbeat.touch()
            heartbeat_time = (now - timedelta(seconds=5)).timestamp()
            os.utime(heartbeat, (heartbeat_time, heartbeat_time))

            with patch("src.api.main.PROJECT_ROOT", Path(temp_dir)):
                response = system_channels()

        channels = {channel["name"]: channel for channel in response["channels"]}
        self.assertEqual(channels["System"]["status"], "monitoring")
        self.assertEqual(channels["System"]["checkpoint_status"], "idle")
        self.assertEqual(channels["Security"]["status"], "requires_admin")
        self.assertIn(4663, channels["Security"]["event_ids"])
        self.assertEqual(response["monitoring_channels"], 1)

    def test_recent_checkpoint_without_heartbeat_is_not_called_running(self):
        self.assertEqual(
            _collector_channel_status("not_running", True, 3, False),
            "recent_activity",
        )
        self.assertEqual(
            _collector_channel_status("not_running", True, 6, False),
            "not_running",
        )
        self.assertEqual(
            _collector_channel_status("not_running", False, None, True),
            "requires_admin",
        )

    def test_idle_pipeline_is_not_misreported_as_degraded(self):
        now = datetime.now(timezone.utc)
        old_activity = now - timedelta(hours=3)

        self.assertEqual(_pipeline_activity_status(old_activity, now), "Idle")
        self.assertEqual(
            _pipeline_activity_status(old_activity, now, pending_count=3),
            "Degraded",
        )
        self.assertEqual(
            _pipeline_activity_status(now - timedelta(minutes=5), now),
            "Operational",
        )

    def test_old_pending_events_degrade_an_active_processor(self):
        now = datetime.now(timezone.utc)

        self.assertEqual(
            _pipeline_activity_status(
                now - timedelta(minutes=1),
                now,
                pending_count=3,
                pending_age_seconds=2 * 60 * 60,
            ),
            "Degraded",
        )


if __name__ == "__main__":
    unittest.main()
