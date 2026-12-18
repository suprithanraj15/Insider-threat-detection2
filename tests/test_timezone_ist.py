import unittest
from datetime import datetime, timezone

from src.api.employee_api import (
    calculate_off_hours_login_share,
    is_ist_work_hour,
    timestamp_in_ist,
)


class TestIstTimezone(unittest.TestCase):
    def test_seven_logons_with_three_off_hours(self):
        result = calculate_off_hours_login_share(3, 7)
        self.assertEqual(result["value"], 42.9)
        self.assertEqual(result["numerator"], 3)
        self.assertEqual(result["denominator"], 7)
    def test_midnight_utc_maps_to_0530_ist(self):
        utc = datetime(2026, 12, 18, 0, 0, tzinfo=timezone.utc)
        ist = timestamp_in_ist(utc)
        self.assertEqual((ist.year, ist.month, ist.day, ist.hour, ist.minute), (2026, 12, 18, 5, 30))

    def test_work_window_boundaries(self):
        before_work = datetime(2026, 12, 18, 3, 29, tzinfo=timezone.utc)  # 08:59 IST
        start_work = datetime(2026, 12, 18, 3, 30, tzinfo=timezone.utc)  # 09:00 IST
        end_work = datetime(2026, 12, 18, 12, 29, tzinfo=timezone.utc)  # 17:59 IST
        after_work = datetime(2026, 12, 18, 12, 30, tzinfo=timezone.utc)  # 18:00 IST

        self.assertFalse(is_ist_work_hour(before_work))
        self.assertTrue(is_ist_work_hour(start_work))
        self.assertTrue(is_ist_work_hour(end_work))
        self.assertFalse(is_ist_work_hour(after_work))

    def test_date_transition_is_converted_before_grouping(self):
        utc = datetime(2026, 12, 18, 18, 30, tzinfo=timezone.utc)
        ist = timestamp_in_ist(utc)
        self.assertEqual((ist.year, ist.month, ist.day), (2026, 12, 19))


if __name__ == "__main__":
    unittest.main()
