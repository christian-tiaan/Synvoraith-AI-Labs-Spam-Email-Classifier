import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class ModelEvaluationStatsApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_stats_exposes_whitelisted_model_evaluation_metrics(self):
        metrics = {
            "total_emails": 100,
            "holdout_accuracy": 0.94,
            "dataset": "Public historical corpus",
            "evaluation_method": "stratified single holdout",
            "training_emails": 80,
            "test_emails": 20,
            "balanced_accuracy": 0.93,
            "spam_precision": 0.91,
            "spam_recall": 0.92,
            "spam_f1": 0.915,
            "legitimate_precision": 0.95,
            "legitimate_recall": 0.94,
            "legitimate_f1": 0.945,
            "confusion_matrix": {
                "labels": ["legitimate", "spam"],
                "matrix": [[10, 1], [2, 7]],
                "true_negative": 10,
                "false_positive": 1,
                "false_negative": 2,
                "true_positive": 7,
            },
            "cross_validation": {
                "method": "5-fold stratified out-of-fold evaluation",
                "folds": 5,
                "emails": 80,
                "accuracy": 0.93,
                "balanced_accuracy": 0.92,
                "threshold_analysis": [
                    {"threshold": 0.5, "spam_precision": 0.9, "spam_recall": 0.91,
                     "spam_f1": 0.905, "false_positives": 2, "false_negatives": 3}
                ],
            },
            "model_comparison": {
                "method": "5-fold stratified cross-validation",
                "emails": 80,
                "ranking_metric": "spam_f1_then_balanced_accuracy",
                "results": [
                    {"model": "Complement Naive Bayes", "folds": 5, "accuracy": 0.94,
                     "balanced_accuracy": 0.93, "spam_precision": 0.92, "spam_recall": 0.91,
                     "spam_f1": 0.915, "fit_time_seconds_per_fold": 0.04}
                ],
            },
            "classification_report": "internal report should not be exposed",
            "private_path": "/private/model/location",
        }
        with patch("app.main.metrics", metrics), patch(
            "app.main.counts", {"total": 12, "spam": 5, "legitimate": 7}
        ):
            response = self.client.get("/api/stats")

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["total"], 12)
        self.assertEqual(data["training_emails"], 100)
        self.assertEqual(data["holdout_accuracy"], 0.94)
        evaluation = data["model_evaluation"]
        self.assertEqual(evaluation["balanced_accuracy"], 0.93)
        self.assertEqual(evaluation["spam_precision"], 0.91)
        self.assertEqual(evaluation["spam_recall"], 0.92)
        self.assertEqual(evaluation["spam_f1"], 0.915)
        self.assertEqual(evaluation["legitimate_f1"], 0.945)
        self.assertEqual(evaluation["confusion_matrix"]["false_positive"], 1)
        self.assertEqual(evaluation["confusion_matrix"]["false_negative"], 2)
        self.assertEqual(evaluation["cross_validation"]["folds"], 5)
        self.assertEqual(evaluation["model_comparison"]["results"][0]["model"], "Complement Naive Bayes")
        self.assertEqual(evaluation["model_comparison"]["results"][0]["spam_f1"], 0.915)
        self.assertEqual(evaluation["cross_validation"]["threshold_analysis"][0]["false_positives"], 2)
        self.assertNotIn("classification_report", evaluation)
        self.assertNotIn("private_path", evaluation)

    def test_stats_returns_null_evaluation_when_metrics_are_not_loaded(self):
        with patch("app.main.metrics", {}):
            response = self.client.get("/api/stats")

        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["model_evaluation"])


if __name__ == "__main__":
    unittest.main()
