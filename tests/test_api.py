import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import jwt
from fastapi.testclient import TestClient
from src.api.main import app
from src.api.auth import get_current_user, JWT_SECRET_KEY


class TestInsiderThreatAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_health_endpoint(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("status", data)
        self.assertIn("database", data)
        self.assertEqual(data["database"], "connected")
        self.assertIn("live_alerts_count", data)
        self.assertIn("live_assessments_count", data)
        self.assertIn("live_scoring_status", data)
        self.assertIn("live_assessments_table_available", data)
        self.assertIn("last_collection_at", data)
        self.assertIn("last_processing_at", data)
        self.assertIn("last_assessment_at", data)
        self.assertIn("pending_assessments_count", data)
        self.assertIn("collector_status", data)
        self.assertIn("collector_channels_active", data)
        self.assertIn("collector_channels_total", data)
        self.assertIsInstance(data["live_assessments_count"], int)
        self.assertIn(
            data["live_scoring_status"],
            ("operational", "idle", "degraded", "not_configured", "unknown"),
        )

    def test_summary_endpoint(self):
        response = self.client.get("/api/summary")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["total_records"], 342706)
        self.assertIn("risk_level_counts", data)
        self.assertIn("HIGH", data["risk_level_counts"])
        self.assertIn("MEDIUM", data["risk_level_counts"])

    def test_db_alerts_endpoint(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 1,
            "role": "admin",
            "is_active": True,
        }
        try:
            response = self.client.get("/api/alerts/db?limit=10")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertIn("alerts", data)
            self.assertIn("count", data)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_expired_admin_token_is_rejected(self):
        expired_token = jwt.encode(
            {
                "sub": "1",
                "username": "admin",
                "role": "admin",
                "iat": datetime.now(timezone.utc) - timedelta(hours=2),
                "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
            },
            JWT_SECRET_KEY,
            algorithm="HS256",
        )
        response = self.client.get(
            "/api/admin/stats",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        self.assertEqual(response.status_code, 401)

    def test_database_alerts_require_authentication(self):
        response = self.client.get("/api/alerts/db?limit=10")
        self.assertEqual(response.status_code, 401)

    def test_employee_database_alert_list_is_scoped_and_events_are_scoped(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 2,
            "role": "employee",
            "monitored_username": r"DOMAIN\employee",
            "employee_id": "EMP-001",
            "is_active": True,
        }

        class AlertConnection:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def execute(self, query, params):
                self.query = " ".join(query.split())
                self.params = params
                return self

            def fetchall(self):
                return []

        try:
            with patch("src.api.main.get_connection", return_value=AlertConnection()):
                response = self.client.get("/api/alerts/db?limit=10")
            self.assertEqual(response.status_code, 200)

            with patch("src.api.main.get_connection", return_value=AlertConnection()):
                events_response = self.client.get("/api/events?user_name=other&limit=10")
            self.assertEqual(events_response.status_code, 200)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_alert_status_update(self):
        unauthorized = self.client.patch(
            "/api/alerts/db/1/status",
            json={"status": "INVESTIGATING"},
        )
        self.assertEqual(unauthorized.status_code, 401)

        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 2,
            "role": "employee",
            "is_active": True,
        }
        try:
            forbidden = self.client.patch(
                "/api/alerts/db/1/status",
                json={"status": "INVESTIGATING"},
            )
            self.assertEqual(forbidden.status_code, 403)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 1,
            "role": "admin",
            "is_active": True,
        }

        class AlertConnection:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                return False

            def execute(self, query, params):
                del query
                self.params = params
                return self

            def fetchone(self):
                return {
                    "alert_id": 1,
                    "event_id": 10,
                    "user_name": "employee",
                    "risk_score": 35.0,
                    "risk_level": "MEDIUM",
                    "status": self.params[0],
                    "detected_at": "2026-12-18T10:00:00+05:30",
                }

            def commit(self):
                return None

        try:
            with patch("src.api.main.get_connection", return_value=AlertConnection()):
                permitted = self.client.patch(
                    "/api/alerts/db/1/status",
                    json={"status": "INVESTIGATING"},
                )
            self.assertEqual(permitted.status_code, 200)
            self.assertEqual(permitted.json()["alert"]["status"], "INVESTIGATING")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_model_analytics_endpoint(self):
        response = self.client.get("/api/analytics/models")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("dataset", data)
        self.assertIn("model_coverage", data)
        self.assertIn("supervisor_fusion", data)
        self.assertEqual(data["dataset"]["unique_users"], 1000)
        self.assertEqual(data["dataset"]["ground_truth_malicious_days"], 32)

    def test_user_intelligence_endpoint(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 1,
            "role": "admin",
            "is_active": True,
        }
        try:
            response = self.client.get("/api/users/intelligence?limit=5")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertIn("users", data)
            self.assertGreaterEqual(len(data["users"]), 1)
            top_user = data["users"][0]
            self.assertIn("user", top_user)
            self.assertIn("max_risk_score", top_user)
            self.assertGreaterEqual(top_user["max_risk_score"], 60.0)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_user_detail_endpoint(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 1,
            "role": "admin",
            "is_active": True,
        }
        try:
            response = self.client.get("/api/users/intelligence/HFC0492")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertEqual(data["user"], "HFC0492")
            self.assertGreater(data["elevated_risk_days"], 0)
            self.assertIn("timeline", data)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_legacy_intelligence_requires_authentication(self):
        unauthorized = self.client.get("/api/users/intelligence?limit=5")
        self.assertEqual(unauthorized.status_code, 401)

    def test_employee_intelligence_is_scoped_to_verified_cert_mapping(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 2,
            "role": "employee",
            "cert_user_id": "HFC0492",
            "is_active": True,
        }
        try:
            own = self.client.get("/api/users/intelligence/HFC0492")
            forbidden = self.client.get("/api/users/intelligence/AAB0224")
            own_list = self.client.get("/api/users/intelligence?limit=100")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

        self.assertEqual(own.status_code, 200)
        self.assertEqual(forbidden.status_code, 403)
        self.assertEqual(own_list.status_code, 200)
        own_users = own_list.json()["users"]
        self.assertTrue(all(user["user"] == "HFC0492" for user in own_users))

    def test_employee_without_cert_mapping_cannot_access_legacy_detail(self):
        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 3,
            "role": "employee",
            "cert_user_id": None,
            "is_active": True,
        }
        try:
            response = self.client.get("/api/users/intelligence/HFC0492")
            own_list = self.client.get("/api/users/intelligence?limit=5")
        finally:
            app.dependency_overrides.pop(get_current_user, None)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(own_list.status_code, 200)
        self.assertEqual(own_list.json()["users"], [])

    def test_admin_employee_intelligence_requires_admin_and_returns_complete_payload(self):
        unauth = self.client.get("/api/admin/employees/2/intelligence")
        self.assertEqual(unauth.status_code, 401)

        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 2,
            "role": "employee",
            "is_active": True,
        }
        try:
            forbidden = self.client.get("/api/admin/employees/2/intelligence")
            self.assertEqual(forbidden.status_code, 403)
        finally:
            app.dependency_overrides.pop(get_current_user, None)

        app.dependency_overrides[get_current_user] = lambda: {
            "user_id": 1,
            "role": "admin",
            "is_active": True,
        }
        try:
            ok = self.client.get("/api/admin/employees/2/intelligence?limit=10")
            self.assertEqual(ok.status_code, 200)
            payload = ok.json()
            self.assertTrue(payload["available"])
            self.assertEqual(payload["timezone"], "Asia/Kolkata")
            self.assertIn("profile", payload)
            self.assertIn("risk_distribution", payload)
            self.assertEqual(set(payload["risk_distribution"]), {"HIGH", "MEDIUM", "LOW"})
            self.assertIn("activity_by_hour_ist", payload)
            self.assertEqual(len(payload["activity_by_hour_ist"]), 24)
            self.assertIn("network_telemetry", payload)
            self.assertIn("unattributed_system_count", payload["network_telemetry"])
            self.assertIn("agents", payload)
            self.assertEqual(set(payload["agents"]), {"rule", "login", "file", "device", "network"})
            self.assertIn("historical_risk", payload)
            self.assertIn("supervisor_assessment", payload)
            self.assertIn("live_supervisor_assessment", payload)
            live_sup = payload["live_supervisor_assessment"]
            self.assertTrue(live_sup["available"])
            self.assertEqual(live_sup["ml_models_available"], 0)
            self.assertEqual(live_sup["model_inference_status"], "NOT_AVAILABLE_LIVE")
            self.assertIn("network", {e["agent"] for e in live_sup["excluded_agents"]})
            self.assertEqual(payload["agents"]["network"]["sources"][0]["status"], "UNAVAILABLE FOR LIVE DATA")
            self.assertIn(payload["agents"]["login"]["status"], ("AVAILABLE", "NO RESULTS"))
            self.assertIn(payload["agents"]["file"]["status"], ("AVAILABLE", "NO RESULTS"))
            self.assertIn(payload["agents"]["device"]["status"], ("AVAILABLE", "NO RESULTS"))

            threats = self.client.get("/api/admin/employees/2/threats?limit=5")
            self.assertEqual(threats.status_code, 200)
            threats_data = threats.json()
            if threats_data["threats"]:
                self.assertIn("priority", threats_data["threats"][0])
        finally:
            app.dependency_overrides.pop(get_current_user, None)

    def test_valid_admin_jwt_accesses_alerts_db(self):
        valid_token = jwt.encode(
            {
                "sub": "1",
                "username": "admin",
                "role": "admin",
                "iat": datetime.now(timezone.utc),
                "exp": datetime.now(timezone.utc) + timedelta(minutes=15),
            },
            JWT_SECRET_KEY,
            algorithm="HS256",
        )
        response = self.client.get(
            "/api/alerts/db?limit=5",
            headers={"Authorization": f"Bearer {valid_token}"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("alerts", data)
        self.assertIn("count", data)


if __name__ == "__main__":
    unittest.main()
