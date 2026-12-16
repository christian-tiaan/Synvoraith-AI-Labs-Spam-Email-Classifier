import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import train


class TrainingEvaluationMetricsTests(unittest.TestCase):
    def test_reports_class_metrics_and_false_positive_negative_counts(self):
        metrics = train.build_evaluation_metrics(
            [0, 0, 0, 1, 1, 1],
            [0, 1, 0, 1, 0, 1],
        )

        self.assertEqual(metrics["holdout_accuracy"], 0.6667)
        self.assertEqual(metrics["balanced_accuracy"], 0.6667)
        self.assertEqual(metrics["spam_precision"], 0.6667)
        self.assertEqual(metrics["spam_recall"], 0.6667)
        self.assertEqual(metrics["spam_f1"], 0.6667)
        self.assertEqual(metrics["legitimate_precision"], 0.6667)
        self.assertEqual(metrics["legitimate_recall"], 0.6667)
        self.assertEqual(metrics["legitimate_f1"], 0.6667)
        self.assertEqual(
            metrics["confusion_matrix"],
            {
                "labels": ["legitimate", "spam"],
                "matrix": [[2, 1], [1, 2]],
                "true_negative": 2,
                "false_positive": 1,
                "false_negative": 1,
                "true_positive": 2,
            },
        )
        self.assertIn("macro avg", metrics["classification_report"])


class ThresholdAnalysisTests(unittest.TestCase):
    def test_threshold_sweep_reports_precision_recall_and_error_counts(self):
        rows = train.build_threshold_analysis(
            [0, 0, 1, 1],
            [0.2, 0.6, 0.4, 0.8],
            thresholds=(0.3, 0.5, 0.7),
        )

        self.assertEqual([row["threshold"] for row in rows], [0.3, 0.5, 0.7])
        self.assertEqual(rows[0]["spam_recall"], 1.0)
        self.assertEqual(rows[0]["false_positives"], 1)
        self.assertEqual(rows[0]["false_negatives"], 0)
        self.assertEqual(rows[1]["spam_precision"], 0.5)
        self.assertEqual(rows[1]["spam_recall"], 0.5)
        self.assertEqual(rows[1]["spam_f1"], 0.5)
        self.assertEqual(rows[1]["false_positives"], 1)
        self.assertEqual(rows[1]["false_negatives"], 1)
        self.assertEqual(rows[2]["spam_precision"], 1.0)
        self.assertEqual(rows[2]["spam_recall"], 0.5)
        self.assertEqual(rows[2]["false_positives"], 0)


class CrossValidationTests(unittest.TestCase):
    def test_stratified_cross_validation_returns_out_of_fold_thresholds(self):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.naive_bayes import MultinomialNB
        from sklearn.pipeline import Pipeline

        texts = [
            "meeting agenda project notes team schedule",
            "quarterly report budget review planning",
            "team meeting minutes action items",
            "project update delivery timeline",
            "invoice payment receipt accounting",
            "lunch plans office calendar",
            "claim cash prize click now offer",
            "winner lottery jackpot claim reward",
            "urgent free money bonus click",
            "limited time offer cash prize",
            "verify account password login now",
            "congratulations winner claim your gift",
        ]
        labels = [0] * 6 + [1] * 6
        model = Pipeline([
            ("tfidf", TfidfVectorizer(min_df=1, ngram_range=(1, 2))),
            ("classifier", MultinomialNB()),
        ])

        result = train.evaluate_cross_validation(model, texts, labels)

        self.assertEqual(result["folds"], 5)
        self.assertEqual(result["emails"], 12)
        self.assertEqual(len(result["threshold_analysis"]), 5)
        self.assertEqual(result["method"], "5-fold stratified out-of-fold evaluation")
        self.assertGreaterEqual(result["accuracy"], 0)
        self.assertLessEqual(result["accuracy"], 1)

    def test_cross_validation_requires_two_examples_per_class(self):
        with self.assertRaisesRegex(ValueError, "two training examples per class"):
            train.evaluate_cross_validation(object(), ["a", "b", "c"], [0, 0, 1])


class ModelComparisonTests(unittest.TestCase):
    def test_benchmarks_four_candidates_with_stratified_metrics(self):
        texts = [
            "meeting agenda project notes team schedule",
            "quarterly report budget review planning",
            "team meeting minutes action items",
            "project update delivery timeline",
            "invoice payment receipt accounting",
            "lunch plans office calendar",
            "claim cash prize click now offer",
            "winner lottery jackpot claim reward",
            "urgent free money bonus click",
            "limited time offer cash prize",
            "verify account password login now",
            "congratulations winner claim your gift",
            "ordinary project meeting notes",
            "monthly accounting report",
            "team schedule and project plan",
            "office lunch calendar",
            "claim your free cash reward",
            "urgent winner prize offer",
            "click now for bonus money",
            "verify password and claim gift",
        ]
        labels = [0] * 10 + [1] * 10

        result = train.evaluate_model_candidates(texts, labels, folds=2)

        self.assertEqual(result["folds"] if "folds" in result else 2, 2)
        self.assertEqual(result["emails"], 20)
        self.assertEqual(len(result["results"]), 4)
        self.assertEqual(
            {row["model"] for row in result["results"]},
            {"Multinomial Naive Bayes", "Complement Naive Bayes", "Logistic Regression", "Linear SVM"},
        )
        for row in result["results"]:
            for key in ("accuracy", "balanced_accuracy", "spam_precision", "spam_recall", "spam_f1"):
                self.assertGreaterEqual(row[key], 0)
                self.assertLessEqual(row[key], 1)
            self.assertGreaterEqual(row["fit_time_seconds_per_fold"], 0)

    def test_model_comparison_requires_two_examples_per_class(self):
        with self.assertRaisesRegex(ValueError, "two training examples per class"):
            train.evaluate_model_candidates(["a", "b", "c"], [0, 0, 1])


class TrainingDeduplicationTests(unittest.TestCase):
    def test_removes_case_and_whitespace_duplicates(self):
        texts = ["  Hello   TEAM  Status update ", "hello team status UPDATE", "A different message"]
        labels = [0, 0, 1]

        unique_texts, unique_labels, stats = train.deduplicate_data(texts, labels)

        self.assertEqual(unique_texts, [texts[0], texts[2]])
        self.assertEqual(unique_labels, labels[::2])
        self.assertEqual(stats["duplicate_emails_removed"], 1)
        self.assertEqual(stats["unique_emails"], 2)

    def test_discards_all_rows_for_conflicting_duplicate_labels(self):
        texts = ["Identical message", " identical   MESSAGE ", "A separate message"]
        labels = [0, 1, 0]

        unique_texts, unique_labels, stats = train.deduplicate_data(texts, labels)

        self.assertEqual(unique_texts, ["A separate message"])
        self.assertEqual(unique_labels, [0])
        self.assertEqual(stats["conflicting_groups_removed"], 1)
        self.assertEqual(stats["conflicting_emails_removed"], 2)

    def test_discards_blank_records_and_reports_them(self):
        unique_texts, unique_labels, stats = train.deduplicate_data(["  ", "A valid message"], [0, 1])

        self.assertEqual(unique_texts, ["A valid message"])
        self.assertEqual(unique_labels, [1])
        self.assertEqual(stats["blank_records_removed"], 1)

    def test_rejects_mismatched_text_and_label_counts(self):
        with self.assertRaisesRegex(ValueError, "same length"):
            train.deduplicate_data(["one"], [])


class TrainingDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_data = train.DATA
        train.DATA = Path(self.temp_dir.name)

    def tearDown(self):
        train.DATA = self.original_data
        self.temp_dir.cleanup()

    def test_archive_download_is_written_to_cache(self):
        class Response(io.BytesIO):
            headers = {"Content-Length": "7"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train.urllib.request, "urlopen", return_value=Response(b"archive")):
            path = train.get_archive("sample.tar.bz2")

        self.assertEqual(path.read_bytes(), b"archive")
        self.assertFalse(path.with_suffix(path.suffix + ".part").exists())

    def test_oversized_archive_is_rejected_and_partial_file_removed(self):
        class Response(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train, "MAX_ARCHIVE_BYTES", 5):
            with patch.object(train.urllib.request, "urlopen", return_value=Response(b"123456")):
                with self.assertRaises(RuntimeError):
                    train.get_archive("oversized.tar.bz2")

        self.assertFalse((train.DATA / "oversized.tar.bz2").exists())
        self.assertFalse((train.DATA / "oversized.tar.bz2.part").exists())

    def test_empty_archive_download_is_rejected(self):
        class Response(io.BytesIO):
            headers = {"Content-Length": "0"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train.urllib.request, "urlopen", return_value=Response(b"")):
            with self.assertRaisesRegex(RuntimeError, "empty"):
                train.get_archive("empty.tar.bz2")

    def test_archive_entry_count_is_bounded(self):
        class Member:
            size = 0
            def isfile(self):
                return False

        class Archive:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def __iter__(self):
                return iter([Member(), Member()])

        with patch.object(train, "ARCHIVES", {1: ["many.tar.bz2"]}):
            with patch.object(train, "MAX_ARCHIVE_MEMBERS", 1):
                with patch.object(train, "get_archive", return_value=Path("unused")):
                    with patch.object(train.tarfile, "open", return_value=Archive()):
                        with self.assertRaisesRegex(RuntimeError, "entries"):
                            train.load_data()

    def test_archive_uncompressed_size_is_bounded(self):
        class Member:
            size = 6
            def isfile(self):
                return True

        class Archive:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def __iter__(self):
                return iter([Member()])

        with patch.object(train, "ARCHIVES", {1: ["expanded.tar.bz2"]}):
            with patch.object(train, "MAX_ARCHIVE_UNPACKED_BYTES", 5):
                with patch.object(train, "get_archive", return_value=Path("unused")):
                    with patch.object(train.tarfile, "open", return_value=Archive()):
                        with self.assertRaisesRegex(RuntimeError, "uncompressed"):
                            train.load_data()


if __name__ == "__main__":
    unittest.main()
