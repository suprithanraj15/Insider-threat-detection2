import inspect
import unittest
from datetime import datetime, timezone, timedelta
from src.live_processor.live_risk_engine import (
    correlate_events,
    evaluate_path_suspiciousness,
    get_file_evidence,
    persist_alerts,
    persist_assessments,
    score_event,
    _rule_description,
)


class TestLiveRiskEngine(unittest.TestCase):
    def test_path_suspiciousness_standard_path(self):
        inc, reasons = evaluate_path_suspiciousness(r"C:\Program Files\McAfee\wps\mc-dad.exe")
        self.assertEqual(inc, 0.0)
        self.assertEqual(len(reasons), 0)

    def test_path_suspiciousness_temp_directory(self):
        inc, reasons = evaluate_path_suspiciousness(r"C:\Users\USER\AppData\Local\Temp\updater.exe")
        self.assertGreaterEqual(inc, 35.0)
        self.assertTrue(any("user/temporary" in r for r in reasons))

    def test_path_suspiciousness_powershell_runner(self):
        inc, reasons = evaluate_path_suspiciousness(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc AAA==")
        self.assertGreaterEqual(inc, 40.0)
        self.assertTrue(any("scripting interpreter" in r for r in reasons))

    def test_score_event_not_assessed(self):
        event = {
            "event_id": 1,
            "event_code": "506",
            "event_category": "UNCLASSIFIED",
            "signal_status": "UNCLASSIFIED",
        }
        res = score_event(event, [], {})
        self.assertEqual(res["assessment_status"], "NOT_ASSESSED")
        self.assertIsNone(res["risk_score"])
        self.assertIsNone(res["risk_level"])

    def test_score_event_benign_service_single(self):
        event = {
            "event_id": 10,
            "event_code": "7045",
            "event_category": "SERVICE_INSTALLED",
            "signal_status": "REVIEW_SIGNAL",
        }
        evidence = {
            "service_name": "StandardVendorService",
            "service_file_name": r"C:\Program Files\Vendor\service.exe",
            "service_account": "LocalSystem",
            "service_start_type": "demand start",
        }
        res = score_event(event, [], evidence)
        self.assertEqual(res["risk_score"], 15.0)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["priority"], "P3")

    def test_score_event_risk_band_boundaries(self):
        event = {
            "event_id": 11,
            "event_code": "7045",
            "event_category": "SERVICE_INSTALLED",
            "signal_status": "REVIEW_SIGNAL",
        }
        routine_service = {
            "service_name": "BoundaryTestService",
            "service_file_name": r"C:\Program Files\Vendor\service.exe",
            "service_account": "LocalSystem",
            "service_start_type": "auto start",
        }
        low_result = score_event(event, [], routine_service)
        self.assertEqual(low_result["risk_score"], 25.0)
        self.assertEqual(low_result["risk_level"], "LOW")

        suspicious_service = {
            **routine_service,
            "service_file_name": r"C:\Users\USER\AppData\Local\Temp\service.exe",
            "service_start_type": "demand start",
        }
        high_result = score_event(
            event,
            [{"event_id": 12, "event_code": "7040"}],
            suspicious_service,
        )
        self.assertEqual(high_result["risk_score"], 65.0)
        self.assertEqual(high_result["risk_level"], "HIGH")

    def test_score_event_correlated_service(self):
        event = {
            "event_id": 20,
            "event_code": "7045",
            "event_category": "SERVICE_INSTALLED",
            "signal_status": "REVIEW_SIGNAL",
        }
        correlated = [{"event_id": 19, "event_code": "7040", "event_timestamp": datetime.now(timezone.utc)}]
        evidence = {
            "service_name": "VendorService",
            "service_file_name": r"C:\Program Files\Vendor\service.exe",
            "service_account": "LocalSystem",
            "service_start_type": "demand start",
        }
        res = score_event(event, correlated, evidence)
        self.assertEqual(res["risk_score"], 30.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertEqual(res["priority"], "P2")

    def test_score_event_malicious_suspicious_service(self):
        event = {
            "event_id": 30,
            "event_code": "7045",
            "event_category": "SERVICE_INSTALLED",
            "signal_status": "REVIEW_SIGNAL",
        }
        correlated = [{"event_id": 29, "event_code": "7040", "event_timestamp": datetime.now(timezone.utc)}]
        evidence = {
            "service_name": "SuspiciousPersistence",
            "service_file_name": r"C:\Users\USER\AppData\Local\Temp\backdoor.exe",
            "service_account": "USER",
            "service_start_type": "auto start",
        }
        res = score_event(event, correlated, evidence)
        # Base (15) + Correlated (15) + Path Temp (35) + User Account (15) + AutoStart (10) = 90
        self.assertGreaterEqual(res["risk_score"], 60.0)
        self.assertEqual(res["risk_level"], "HIGH")
        self.assertEqual(res["priority"], "P1")

    def test_assessments_commit_independently_of_alerts(self):
        assessment_source = inspect.getsource(persist_assessments)
        alert_source = inspect.getsource(persist_alerts)
        self.assertIn("conn.commit()", assessment_source)
        self.assertIn("conn.commit()", alert_source)

    def test_attribution_and_rule_descriptions(self):
        desc = _rule_description("suspicious_service_path")
        self.assertIn("temporary directory", desc)
        unknown_desc = _rule_description("custom_test_rule")
        self.assertEqual(unknown_desc, "Custom Test Rule")

    def test_service_event_attribution(self):
        event = {
            "event_id": 10,
            "event_code": "7045",
            "event_category": "SERVICE_INSTALLED",
            "signal_status": "REVIEW_SIGNAL",
        }
        evidence = {
            "service_name": "StandardVendorService",
            "service_file_name": r"C:\Program Files\Vendor\service.exe",
            "service_account": "LocalSystem",
            "service_start_type": "demand start",
        }
        res = score_event(event, [], evidence)
        self.assertEqual(res["detection_source"], "Live Windows Rule-Based Risk Engine")
        self.assertTrue(isinstance(res["triggered_rules"], list))
        self.assertEqual(len(res["triggered_rules"]), 1)
        self.assertEqual(res["triggered_rules"][0]["rule"], "base_lifecycle_signal")

    def test_not_assessed_and_unscored_attribution(self):
        unassessed = score_event({"signal_status": "UNCLASSIFIED", "event_category": "UNCLASSIFIED"}, [], {})
        self.assertEqual(unassessed["triggered_rules"], [])
        self.assertEqual(unassessed["detection_source"], "Live Windows Rule-Based Risk Engine")

        unscored = score_event({"signal_status": "REVIEW_SIGNAL", "event_category": "UNKNOWN_SIGNAL"}, [], {})
        self.assertEqual(unscored["assessment_status"], "UNSCORED")
        self.assertEqual(unscored["triggered_rules"], [])
        self.assertEqual(unscored["detection_source"], "Live Windows Rule-Based Risk Engine")

    def test_classify_new_events(self):
        from src.live_processor.event_processor import classify_event

        # 4624 Logon Success
        e_logon = classify_event({
            "event_code": "4624",
            "event_source": "Microsoft-Windows-Security-Auditing",
            "host_name": "CORP-PC1",
            "event_timestamp": datetime.now(timezone.utc),
        })
        self.assertEqual(e_logon["event_category"], "LOGON_SUCCESS")
        self.assertEqual(e_logon["signal_status"], "REVIEW_SIGNAL")

        # 4625 Logon Failure
        e_fail = classify_event({
            "event_code": "4625",
            "event_source": "Microsoft-Windows-Security-Auditing",
            "host_name": "CORP-PC1",
            "event_timestamp": datetime.now(timezone.utc),
        })
        self.assertEqual(e_fail["event_category"], "LOGON_FAILURE")
        self.assertEqual(e_fail["signal_status"], "REVIEW_SIGNAL")

        # 2003 DriverFrameworks
        e_dev1 = classify_event({
            "event_code": "2003",
            "event_source": "Microsoft-Windows-DriverFrameworks-UserMode",
            "host_name": "CORP-PC1",
            "event_timestamp": datetime.now(timezone.utc),
        })
        self.assertEqual(e_dev1["event_category"], "DEVICE_ACTIVITY")
        self.assertEqual(e_dev1["signal_status"], "REVIEW_SIGNAL")

        # 6416 External Device
        e_dev2 = classify_event({
            "event_code": "6416",
            "event_source": "Microsoft-Windows-Security-Auditing",
            "host_name": "CORP-PC1",
            "event_timestamp": datetime.now(timezone.utc),
        })
        self.assertEqual(e_dev2["event_category"], "DEVICE_ACTIVITY")
        self.assertEqual(e_dev2["signal_status"], "REVIEW_SIGNAL")

    def test_score_event_logon_success_unusual_hours(self):
        late_dt = datetime(2026, 10, 31, 23, 15, 0, tzinfo=timezone.utc)
        event = {
            "event_id": 50,
            "event_code": "4624",
            "event_category": "LOGON_SUCCESS",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": late_dt,
        }
        res = score_event(event, [], {})
        self.assertEqual(res["assessment_status"], "UNUSUAL_LOGIN_TIME_MEDIUM")
        self.assertEqual(res["risk_score"], 60.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertEqual(res["priority"], "P2")
        self.assertEqual(res["detection_source"], "Live Windows Rule-Based Risk Engine")
        self.assertEqual(res["triggered_rules"][0]["rule"], "unusual_login_time")

    def test_score_event_logon_success_routine_hours(self):
        routine_dt = datetime(2026, 10, 31, 10, 0, 0, tzinfo=timezone.utc)
        event = {
            "event_id": 51,
            "event_code": "4624",
            "event_category": "LOGON_SUCCESS",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": routine_dt,
        }
        res = score_event(event, [], {})
        self.assertEqual(res["assessment_status"], "ROUTINE_LOGON")
        self.assertIsNone(res["risk_score"])
        self.assertIsNone(res["risk_level"])
        self.assertEqual(res["triggered_rules"], [])
        self.assertEqual(res["detection_source"], "Live Windows Rule-Based Risk Engine")

    def test_score_event_logon_success_ist_work_window_boundaries(self):
        for utc_timestamp in (
            datetime(2026, 10, 31, 3, 30, 0, tzinfo=timezone.utc),
            datetime(2026, 10, 31, 12, 30, 0, tzinfo=timezone.utc),
        ):
            event = {
                "event_id": 52,
                "event_code": "4624",
                "event_category": "LOGON_SUCCESS",
                "signal_status": "REVIEW_SIGNAL",
                "event_timestamp": utc_timestamp,
            }
            result = score_event(event, [], {})
            self.assertEqual(result["assessment_status"], "ROUTINE_LOGON")
            self.assertIsNone(result["risk_level"])

        outside_window_event = {
            "event_id": 53,
            "event_code": "4624",
            "event_category": "LOGON_SUCCESS",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime(2026, 10, 31, 12, 31, 0, tzinfo=timezone.utc),
        }
        outside_result = score_event(outside_window_event, [], {})
        self.assertEqual(outside_result["risk_score"], 60.0)
        self.assertEqual(outside_result["risk_level"], "MEDIUM")

    def test_score_event_logon_failure(self):
        event = {
            "event_id": 60,
            "event_code": "4625",
            "event_category": "LOGON_FAILURE",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime.now(timezone.utc),
        }
        res = score_event(event, [], {})
        self.assertEqual(res["assessment_status"], "FAILED_LOGIN_DETECTED")
        self.assertEqual(res["risk_score"], 15.0)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["priority"], "P3")
        self.assertEqual(res["triggered_rules"][0]["rule"], "failed_login_burst")
        self.assertEqual(res["detection_source"], "Live Windows Rule-Based Risk Engine")

    def test_score_event_logon_failure_burst_3_attempts(self):
        # 3 failures within 5 minutes score 35 (MEDIUM).
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 63,
            "event_code": "4625",
            "event_category": "LOGON_FAILURE",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {"event_id": 62, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=1)},
            {"event_id": 61, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=2)},
        ]
        res = score_event(event, correlated, {})
        self.assertEqual(res["assessment_status"], "FAILED_LOGIN_BURST_MEDIUM")
        self.assertEqual(res["risk_score"], 35.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertEqual(res["priority"], "P2")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("failed_login_burst_repeat", rule_names)

    def test_score_event_logon_failure_burst_5_attempts(self):
        # 5 failures within 5 minutes -> MEDIUM risk (60.0).
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 65,
            "event_code": "4625",
            "event_category": "LOGON_FAILURE",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {"event_id": 64, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(seconds=30)},
            {"event_id": 63, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=1)},
            {"event_id": 62, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=2)},
            {"event_id": 61, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=3)},
        ]
        res = score_event(event, correlated, {})
        self.assertEqual(res["assessment_status"], "FAILED_LOGIN_BURST_MEDIUM")
        self.assertEqual(res["risk_score"], 60.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertEqual(res["priority"], "P2")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("failed_login_burst_high", rule_names)

    def test_score_event_logon_failure_followed_by_success(self):
        # Multiple failures followed by successful login -> Escalation bonus (+15.0)
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 64,
            "event_code": "4625",
            "event_category": "LOGON_FAILURE",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {"event_id": 63, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=1)},
            {"event_id": 62, "event_code": "4625", "event_category": "LOGON_FAILURE", "event_timestamp": now - timedelta(minutes=2)},
            {"event_id": 65, "event_code": "4624", "event_category": "LOGON_SUCCESS", "event_timestamp": now + timedelta(seconds=10)},
        ]
        res = score_event(event, correlated, {})
        # Base (15) + Burst Medium (20) + Success after failure (15) = 50.0 (MEDIUM)
        self.assertEqual(res["risk_score"], 50.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("login_success_after_burst", rule_names)

    def test_correlate_events_logon_burst(self):
        from src.live_processor.live_risk_engine import correlate_events
        now = datetime.now(timezone.utc)
        events = [
            {
                "event_id": 1,
                "event_code": "4625",
                "event_category": "LOGON_FAILURE",
                "user_name": "TargetUser",
                "host_name": "HOST-01",
                "event_timestamp": now,
            },
            {
                "event_id": 2,
                "event_code": "4625",
                "event_category": "LOGON_FAILURE",
                "user_name": "TargetUser",
                "host_name": "HOST-01",
                "event_timestamp": now - timedelta(minutes=2),
            },
            {
                "event_id": 3,
                "event_code": "4625",
                "event_category": "LOGON_FAILURE",
                "user_name": "DifferentUser",
                "host_name": "HOST-01",
                "event_timestamp": now - timedelta(minutes=1),
            },
        ]
        correlated = correlate_events(events)
        # Event 1 should correlate with Event 2 (same user & host within window), but not Event 3
        ev1_matches = correlated[0]["correlated_events"]
        match_ids = [m["event_id"] for m in ev1_matches]
        self.assertIn(2, match_ids)
        self.assertNotIn(3, match_ids)

    def test_score_event_device_activity_generic(self):
        # Generic USB connection (e.g. mouse, keyboard) without mass storage -> LOW risk (15.0)
        event = {
            "event_id": 70,
            "event_code": "2003",
            "event_category": "DEVICE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime.now(timezone.utc),
        }
        res = score_event(event, [], {})
        self.assertEqual(res["assessment_status"], "DEVICE_ACTIVITY_DETECTED")
        self.assertEqual(res["risk_score"], 15.0)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["priority"], "P3")
        self.assertEqual(res["triggered_rules"][0]["rule"], "device_activity")
        self.assertEqual(res["detection_source"], "Live Windows Rule-Based Risk Engine")

    def test_score_event_device_activity_usb_storage(self):
        # A USB storage connection alone is not evidence of data transfer.
        event = {
            "event_id": 71,
            "event_code": "2101",
            "event_category": "DEVICE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime.now(timezone.utc),
        }
        evidence = {
            "device_type": "USB_STORAGE",
            "device_action": "CONNECTED",
            "device_vendor": "SanDisk",
            "device_product": "3.2Gen1",
        }
        res = score_event(event, [], evidence)
        self.assertEqual(res["assessment_status"], "DEVICE_ACTIVITY_DETECTED")
        self.assertEqual(res["risk_score"], 20.0)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["priority"], "P3")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("usb_storage_device", rule_names)

    def test_device_log_fanout_does_not_count_as_reconnect_churn(self):
        now = datetime.now(timezone.utc)
        instance_id = r"USB\VID_1234&PID_5678\SERIAL"
        events = [
            {
                "event_id": event_id,
                "event_code": str(event_id),
                "event_category": "DEVICE_ACTIVITY",
                "signal_status": "REVIEW_SIGNAL",
                "host_name": "HOST-01",
                "event_timestamp": now - timedelta(minutes=offset),
                "details": {
                    "device_type": "USB_STORAGE",
                    "device_action": "USB_OPERATION",
                    "instance_id": instance_id,
                },
            }
            for event_id, offset in ((71, 2), (72, 1), (73, 0))
        ]

        assessed = correlate_events(events)
        current = assessed[-1]
        result = score_event(
            current["event"],
            current["correlated_events"],
            current["extracted_evidence"],
        )

        self.assertEqual(current["extracted_evidence"]["device_type"], "USB_STORAGE")
        self.assertEqual(current["extracted_evidence"]["instance_id"], instance_id)
        self.assertEqual(result["risk_score"], 20.0)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertNotIn(
            "device_frequent_reconnect",
            [rule["rule"] for rule in result["triggered_rules"]],
        )

    def test_device_activity_on_other_devices_does_not_count_as_churn(self):
        now = datetime.now(timezone.utc)
        events = [
            {
                "event_id": 81,
                "event_code": "2100",
                "event_category": "DEVICE_ACTIVITY",
                "signal_status": "REVIEW_SIGNAL",
                "host_name": "HOST-01",
                "event_timestamp": now - timedelta(minutes=2),
                "details": {
                    "device_type": "USB_STORAGE",
                    "device_action": "CONNECTED",
                    "instance_id": r"USB\VID_1234&PID_5678\DEVICE-A",
                },
            },
            {
                "event_id": 82,
                "event_code": "2101",
                "event_category": "DEVICE_ACTIVITY",
                "signal_status": "REVIEW_SIGNAL",
                "host_name": "HOST-01",
                "event_timestamp": now - timedelta(minutes=1),
                "details": {
                    "device_type": "USB_STORAGE",
                    "device_action": "DISCONNECTED",
                    "instance_id": r"USB\VID_1234&PID_5678\DEVICE-B",
                },
            },
            {
                "event_id": 83,
                "event_code": "1010",
                "event_category": "DEVICE_ACTIVITY",
                "signal_status": "REVIEW_SIGNAL",
                "host_name": "HOST-01",
                "event_timestamp": now,
                "details": {
                    "device_type": "USB_STORAGE",
                    "device_action": "DISCONNECTED",
                    "instance_id": r"USB\VID_1234&PID_5678\DEVICE-A",
                },
            },
        ]

        assessed = correlate_events(events)
        current = assessed[-1]
        result = score_event(
            current["event"],
            current["correlated_events"],
            current["extracted_evidence"],
        )

        self.assertEqual(result["risk_score"], 20.0)
        self.assertEqual(result["risk_level"], "LOW")

    def test_score_event_device_activity_frequent_churn(self):
        # Repeated transitions for the same device are elevated above a single connection.
        now = datetime.now(timezone.utc)
        instance_id = r"USB\VID_1234&PID_5678\SERIAL"
        event = {
            "event_id": 73,
            "event_code": "1010",
            "event_category": "DEVICE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {
                "event_id": 72,
                "event_code": "2101",
                "event_category": "DEVICE_ACTIVITY",
                "event_timestamp": now - timedelta(minutes=1),
                "device_identity": instance_id.casefold(),
                "device_action": "DISCONNECTED",
            },
            {
                "event_id": 71,
                "event_code": "2100",
                "event_category": "DEVICE_ACTIVITY",
                "event_timestamp": now - timedelta(minutes=2),
                "device_identity": instance_id.casefold(),
                "device_action": "CONNECTED",
            },
        ]
        evidence = {
            "device_type": "USB_STORAGE",
            "device_action": "CONNECTED",
            "instance_id": instance_id,
        }
        res = score_event(event, correlated, evidence)
        self.assertEqual(res["risk_score"], 30.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertEqual(res["priority"], "P2")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("device_frequent_reconnect", rule_names)

    def test_score_event_file_routine_access(self):
        # Routine file read/access -> LOW risk (10.0)
        event = {
            "event_id": 80,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime.now(timezone.utc),
        }
        evidence = {
            "file_path": r"C:\Users\USER\Documents\report.docx",
            "file_operation": "READ",
            "is_browser_download": False,
            "is_removable_drive": False,
        }
        res = score_event(event, [], evidence)
        self.assertEqual(res["assessment_status"], "FILE_ACTIVITY_ROUTINE")
        self.assertEqual(res["risk_score"], 10.0)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["priority"], "P3")

    def test_score_event_file_browser_download(self):
        # Browser download -> LOW risk (15.0) - clearly distinguished from internal copy
        event = {
            "event_id": 81,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": datetime(2026, 11, 13, 4, 30, tzinfo=timezone.utc),
        }
        evidence = {
            "file_path": r"C:\Users\USER\Downloads\archive.zip",
            "file_operation": "DOWNLOADED",
            "is_browser_download": True,
            "is_removable_drive": False,
        }
        res = score_event(event, [], evidence)
        self.assertEqual(res["risk_score"], 15.0)
        self.assertEqual(res["risk_level"], "LOW")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("browser_download", rule_names)

    def test_file_download_risk_uses_ist_workday_boundaries(self):
        samples = (
            (datetime(2026, 11, 13, 3, 30, tzinfo=timezone.utc), 15.0, "LOW"),
            (datetime(2026, 11, 13, 12, 31, tzinfo=timezone.utc), 35.0, "MEDIUM"),
            (datetime(2026, 11, 13, 17, 30, tzinfo=timezone.utc), 70.0, "HIGH"),
            (datetime(2026, 11, 13, 3, 29, tzinfo=timezone.utc), 35.0, "MEDIUM"),
        )
        for event_id, (timestamp, expected_score, expected_level) in enumerate(samples, 200):
            with self.subTest(timestamp=timestamp):
                result = score_event(
                    {
                        "event_id": event_id,
                        "event_code": "4663",
                        "event_category": "FILE_ACTIVITY",
                        "signal_status": "REVIEW_SIGNAL",
                        "event_timestamp": timestamp,
                    },
                    [],
                    {
                        "file_path": r"C:\Users\USER\Downloads\archive.zip",
                        "file_operation": "DOWNLOADED",
                        "is_browser_download": True,
                        "is_removable_drive": False,
                    },
                )
                self.assertEqual(result["risk_score"], expected_score)
                self.assertEqual(result["risk_level"], expected_level)

    def test_ten_bulk_downloads_remain_low_risk(self):
        now = datetime(2026, 11, 13, 4, 30, tzinfo=timezone.utc)
        event = {
            "event_id": 220,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {
                "event_id": event_id,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": now - timedelta(seconds=event_id),
                "file_operation": "DOWNLOADED",
                "file_path": fr"C:\Users\USER\Downloads\file_{event_id}.zip",
            }
            for event_id in range(221, 230)
        ]
        result = score_event(
            event,
            correlated,
            {
                "file_path": r"C:\Users\USER\Downloads\archive.zip",
                "file_operation": "DOWNLOADED",
                "is_browser_download": True,
                "is_removable_drive": False,
            },
        )
        self.assertEqual(result["risk_score"], 15.0)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertNotIn(
            "bulk_file_download",
            [rule["rule"] for rule in result["triggered_rules"]],
        )

    def test_repeated_audit_records_for_one_file_do_not_count_as_bulk(self):
        now = datetime(2026, 11, 13, 4, 30, tzinfo=timezone.utc)
        event = {
            "event_id": 240,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {
                "event_id": event_id,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": now - timedelta(seconds=event_id),
                "file_operation": "DOWNLOADED",
                "file_path": r"C:\Users\USER\Downloads\same.zip",
            }
            for event_id in range(241, 250)
        ]
        result = score_event(
            event,
            correlated,
            {
                "file_path": r"C:\Users\USER\Downloads\same.zip",
                "file_operation": "DOWNLOADED",
                "is_browser_download": True,
                "is_removable_drive": False,
            },
        )
        self.assertEqual(result["risk_score"], 15.0)
        self.assertNotIn(
            "bulk_file_download",
            [rule["rule"] for rule in result["triggered_rules"]],
        )

    def test_download_path_read_is_not_a_download(self):
        evidence = get_file_evidence(
            {
                "details": {
                    "file_path": r"C:\Users\USER\Downloads\archive.zip",
                    "access_mask": "0x1",
                    "access_list": "ReadData (or ListDirectory)",
                }
            }
        )
        self.assertEqual(evidence["file_operation"], "READ")
        self.assertFalse(evidence["is_browser_download"])

    def test_folder_read_burst_does_not_raise_medium_risk(self):
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 260,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        evidence = get_file_evidence(
            {
                "details": {
                    "file_path": r"C:\Users\USER\Downloads",
                    "access_mask": "0x1",
                    "access_list": "ReadData (or ListDirectory)",
                }
            }
        )
        correlated = [
            {
                "event_id": event_id,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": now - timedelta(seconds=event_id),
                "file_operation": "READ",
                "file_path": r"C:\Users\USER\Downloads",
            }
            for event_id in range(261, 299)
        ]

        result = score_event(event, correlated, evidence)

        self.assertEqual(result["risk_score"], 10.0)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertNotIn(
            "bulk_file_copy",
            [rule["rule"] for rule in result["triggered_rules"]],
        )

    def test_file_event_details_are_merged_and_user_scoped(self):
        timestamp = datetime(2026, 11, 13, 4, 30, tzinfo=timezone.utc)
        events = [
            {
                "event_id": 230,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": timestamp,
                "host_name": "PC1",
                "user_name": "Alice",
                "details": {
                    "file_path": r"C:\Users\Alice\Downloads\a.zip",
                    "access_mask": "0x2",
                },
            },
            {
                "event_id": 231,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": timestamp + timedelta(seconds=30),
                "host_name": "PC1",
                "user_name": "Bob",
                "details": {
                    "file_path": r"C:\Users\Bob\Downloads\b.zip",
                    "access_mask": "0x2",
                },
            },
        ]
        result = correlate_events(events)
        first = result[0]
        self.assertEqual(first["extracted_evidence"]["file_operation"], "DOWNLOADED")
        self.assertTrue(first["extracted_evidence"]["is_browser_download"])
        self.assertEqual(first["correlated_events"], [])

    def test_score_event_file_removable_transfer_with_usb(self):
        # Transfer to removable drive with active correlated USB device -> Escalated MEDIUM risk (45.0)
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 82,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {"event_id": 75, "event_code": "2101", "event_category": "DEVICE_ACTIVITY", "event_timestamp": now - timedelta(minutes=1)},
        ]
        evidence = {
            "file_path": r"E:\Backup\database_dump.sql",
            "destination_path": r"E:\Backup\database_dump.sql",
            "file_operation": "COPIED",
            "is_browser_download": False,
            "is_removable_drive": True,
        }
        res = score_event(event, correlated, evidence)
        # Base (10) + Removable (20) + USB Correlated (15) = 45.0 (MEDIUM)
        self.assertEqual(res["risk_score"], 45.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("removable_drive_transfer", rule_names)
        self.assertIn("usb_file_transfer_correlated", rule_names)

    def test_score_event_bulk_file_creation_burst(self):
        # 10 or more creations score 30 (MEDIUM).
        now = datetime.now(timezone.utc)
        event = {
            "event_id": 100,
            "event_code": "4663",
            "event_category": "FILE_ACTIVITY",
            "signal_status": "REVIEW_SIGNAL",
            "event_timestamp": now,
        }
        correlated = [
            {
                "event_id": i,
                "event_code": "4663",
                "event_category": "FILE_ACTIVITY",
                "event_timestamp": now - timedelta(seconds=i * 5),
                "file_operation": "CREATED",
                "file_path": rf"C:\Users\USER\Documents\file_{i}.txt",
            }
            for i in range(101, 111)  # 10 correlated file creations
        ]
        evidence = {
            "file_path": r"C:\Users\USER\Documents\file_0.txt",
            "file_operation": "CREATED",
            "is_browser_download": False,
            "is_removable_drive": False,
        }
        res = score_event(event, correlated, evidence)
        # Base (10) + Bulk Creation (20) = 30.0 (MEDIUM).
        self.assertEqual(res["risk_score"], 30.0)
        self.assertEqual(res["risk_level"], "MEDIUM")
        rule_names = [r["rule"] for r in res["triggered_rules"]]
        self.assertIn("bulk_file_creation", rule_names)

    def test_bulk_download_requires_more_than_ten_distinct_files(self):
        now = datetime(2026, 11, 13, 4, 30, tzinfo=timezone.utc)

        for file_count, expected_level in ((10, "LOW"), (11, "MEDIUM")):
            events = [
                {
                    "event_id": 300 + index,
                    "event_code": "4663",
                    "event_category": "FILE_ACTIVITY",
                    "signal_status": "REVIEW_SIGNAL",
                    "event_timestamp": now - timedelta(seconds=index * 10),
                    "host_name": "PC1",
                    "user_name": "Alice",
                    "details": {
                        "file_path": (
                            rf"C:\Users\Alice\Downloads\file_{index}.zip"
                        ),
                        "access_mask": "0x2",
                    },
                }
                for index in range(file_count)
            ]
            assessed = correlate_events(events)[0]
            result = score_event(
                assessed["event"],
                assessed["correlated_events"],
                assessed["extracted_evidence"],
            )

            self.assertEqual(result["risk_level"], expected_level)
            self.assertEqual(
                "bulk_file_download" in {
                    rule["rule"] for rule in result["triggered_rules"]
                },
                file_count == 11,
            )

    def test_simulation_scenarios_match_expected_levels(self):
        from src.api.simulation import (
            assess_simulated_events,
            build_scenario_events,
        )

        scenario_keys = (
            "suspicious_service_install",
            "correlated_service_persistence",
            "unusual_hours_login",
            "removable_device",
            "failed_login",
        )
        for key in scenario_keys:
            with self.subTest(scenario=key):
                scenario, events = build_scenario_events(
                    key,
                    "SIMULATED-WINDOWS-HOST",
                    "simulated.user",
                )
                assessed = assess_simulated_events(events)
                self.assertEqual(
                    [item["assessment"]["risk_level"] for item in assessed],
                    [scenario["expected_level"]] * len(events),
                )


if __name__ == "__main__":
    unittest.main()
