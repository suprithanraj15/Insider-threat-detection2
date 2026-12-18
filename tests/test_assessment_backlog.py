import unittest
from unittest.mock import call, patch

from src.api.main import _process_live_pipeline_batch
from src.live_processor.live_risk_engine import (
    BATCH_SIZE,
    SCORABLE_EVENT_CATEGORIES,
    fetch_processed_events,
)


class _QueryResult:
    def fetchall(self):
        return []

    def fetchone(self):
        return {"pending_count": 0}


class _CaptureConnection:
    def execute(self, query, params=()):
        self.query = " ".join(query.split())
        self.params = params
        return _QueryResult()


class _ContextConnection(_CaptureConnection):
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class TestAssessmentBacklog(unittest.TestCase):
    def test_fetches_only_unassessed_supported_review_signals(self):
        connection = _CaptureConnection()

        fetch_processed_events(connection, limit=17, oldest_first=True)

        self.assertIn("p.signal_status = 'REVIEW_SIGNAL'", connection.query)
        self.assertIn("p.event_category IN", connection.query)
        self.assertIn("NOT EXISTS", connection.query)
        self.assertIn("a.event_id = e.event_id", connection.query)
        self.assertIn(
            "ORDER BY e.event_timestamp ASC, e.event_id ASC",
            connection.query,
        )
        self.assertEqual(
            connection.params,
            (*SCORABLE_EVENT_CATEGORIES, 17),
        )

    def test_newest_first_order_is_available_for_live_scoring(self):
        connection = _CaptureConnection()

        fetch_processed_events(connection, limit=BATCH_SIZE)

        self.assertIn(
            "ORDER BY e.event_timestamp DESC, e.event_id DESC",
            connection.query,
        )

    def test_pipeline_assesses_backlog_even_without_new_processing(self):
        assessment_result = {
            "assessments_saved": 3,
            "alerts_persisted": 1,
        }
        with patch(
            "src.api.main.psycopg.connect",
            return_value=_ContextConnection(),
        ):
            with patch(
                "src.live_processor.event_processor.process_batch",
                return_value=0,
            ):
                with patch(
                    "src.live_processor.live_risk_engine.run_assessment",
                    side_effect=[assessment_result, assessment_result],
                ) as run_assessment:
                    result = _process_live_pipeline_batch()

        self.assertEqual(
            run_assessment.call_args_list,
            [
                call(persist=True, limit=BATCH_SIZE, oldest_first=True),
                call(persist=True, limit=BATCH_SIZE, oldest_first=False),
            ],
        )
        self.assertEqual(result["assessed_count"], 6)
        self.assertEqual(result["alerts_count"], 2)


if __name__ == "__main__":
    unittest.main()
