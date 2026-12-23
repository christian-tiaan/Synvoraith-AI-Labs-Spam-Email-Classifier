from __future__ import annotations
import email, tarfile, urllib.request, json, os
from email import policy
from pathlib import Path
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict, cross_validate, train_test_split
from sklearn.naive_bayes import ComplementNB, MultinomialNB
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "corpus"
MODELS = ROOT / "models"
BASE = "https://spamassassin.apache.org/old/publiccorpus/"
ARCHIVES = {
    1: ["20030228_spam.tar.bz2", "20030228_spam_2.tar.bz2"],
    0: ["20030228_easy_ham.tar.bz2", "20030228_easy_ham_2.tar.bz2"],
}

MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 20_000
MAX_ARCHIVE_UNPACKED_BYTES = 512 * 1024 * 1024
MAX_EMAIL_BYTES = 2_000_000
DOWNLOAD_CHUNK_BYTES = 64 * 1024


def get_archive(name):
    DATA.mkdir(parents=True, exist_ok=True)
    path = DATA / name
    if path.exists():
        cached_size = path.stat().st_size
        if 0 < cached_size <= MAX_ARCHIVE_BYTES:
            return path
        path.unlink()

    temporary_path = path.with_suffix(path.suffix + ".part")
    req = urllib.request.Request(BASE + name, headers={"User-Agent": "Synvoraith-AI-Labs/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=90) as response:
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > MAX_ARCHIVE_BYTES:
                raise RuntimeError(f"Corpus archive is larger than the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB safety limit.")
            total = 0
            with temporary_path.open("wb") as out:
                while True:
                    chunk = response.read(DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ARCHIVE_BYTES:
                        raise RuntimeError(f"Corpus archive exceeded the {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB safety limit.")
                    out.write(chunk)
        if total == 0:
            raise RuntimeError("The corpus archive download was empty.")
        temporary_path.replace(path)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return path

def extract_text(raw):
    msg = email.message_from_bytes(raw, policy=policy.default)
    chunks = [str(msg.get("subject", ""))]
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_type() == "text/plain" and not part.get_filename():
            try:
                chunks.append(str(part.get_content()))
            except (LookupError, UnicodeError):
                pass
    return "\n".join(chunks).strip()

def load_data():
    texts, labels = [], []
    for label, names in ARCHIVES.items():
        for name in names:
            with tarfile.open(get_archive(name), "r:bz2") as archive:
                member_count = 0
                unpacked_bytes = 0
                for member in archive:
                    member_count += 1
                    if member_count > MAX_ARCHIVE_MEMBERS:
                        raise RuntimeError(
                            f"Corpus archive contains more than {MAX_ARCHIVE_MEMBERS} entries."
                        )
                    if not member.isfile():
                        continue
                    unpacked_bytes += max(member.size, 0)
                    if unpacked_bytes > MAX_ARCHIVE_UNPACKED_BYTES:
                        raise RuntimeError(
                            "Corpus archive exceeds the uncompressed data safety limit."
                        )
                    if member.size < 0 or member.size > MAX_EMAIL_BYTES:
                        continue
                    stream = archive.extractfile(member)
                    if stream is None:
                        continue
                    try:
                        raw = stream.read(MAX_EMAIL_BYTES + 1)
                        if len(raw) > MAX_EMAIL_BYTES:
                            continue
                        text = extract_text(raw)
                    except Exception:
                        continue
                    if len(text) >= 30:
                        texts.append(text)
                        labels.append(label)
    if len(texts) < 100:
        raise RuntimeError("Not enough usable messages were downloaded from the public corpus.")
    return texts, labels

def deduplicate_data(texts, labels):
    """Remove repeated emails before splitting to prevent train/test leakage.

    Case and whitespace differences are normalized for matching. If identical
    normalized content appears with conflicting labels, the entire group is
    excluded rather than teaching the model contradictory examples.
    """
    if len(texts) != len(labels):
        raise ValueError("Texts and labels must have the same length.")

    groups = {}
    blank_records_removed = 0
    for text, label in zip(texts, labels):
        normalized = " ".join(str(text).casefold().split())
        if not normalized:
            blank_records_removed += 1
            continue
        if normalized not in groups:
            groups[normalized] = {
                "text": text,
                "label": label,
                "count": 1,
                "conflicting": False,
            }
        else:
            group = groups[normalized]
            group["count"] += 1
            if group["label"] != label:
                group["conflicting"] = True

    unique_texts, unique_labels = [], []
    duplicate_emails_removed = 0
    conflicting_groups_removed = 0
    conflicting_emails_removed = 0
    for group in groups.values():
        duplicate_emails_removed += group["count"] - 1
        if group["conflicting"]:
            conflicting_groups_removed += 1
            conflicting_emails_removed += group["count"]
            continue
        unique_texts.append(group["text"])
        unique_labels.append(group["label"])

    stats = {
        "input_emails": len(texts),
        "duplicate_emails_removed": duplicate_emails_removed,
        "conflicting_groups_removed": conflicting_groups_removed,
        "conflicting_emails_removed": conflicting_emails_removed,
        "blank_records_removed": blank_records_removed,
        "unique_emails": len(unique_texts),
    }
    return unique_texts, unique_labels, stats



def build_evaluation_metrics(y_true, y_pred):
    """Return class-aware holdout metrics with explicit false-positive/negative counts."""
    report = classification_report(
        y_true,
        y_pred,
        labels=[0, 1],
        target_names=["legitimate", "spam"],
        output_dict=True,
        zero_division=0,
    )
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    true_negative, false_positive, false_negative, true_positive = (
        int(matrix[0][0]), int(matrix[0][1]), int(matrix[1][0]), int(matrix[1][1])
    )
    return {
        "holdout_accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "spam_precision": round(float(report["spam"]["precision"]), 4),
        "spam_recall": round(float(report["spam"]["recall"]), 4),
        "spam_f1": round(float(report["spam"]["f1-score"]), 4),
        "legitimate_precision": round(float(report["legitimate"]["precision"]), 4),
        "legitimate_recall": round(float(report["legitimate"]["recall"]), 4),
        "legitimate_f1": round(float(report["legitimate"]["f1-score"]), 4),
        "confusion_matrix": {
            "labels": ["legitimate", "spam"],
            "matrix": matrix.tolist(),
            "true_negative": true_negative,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "true_positive": true_positive,
        },
        "classification_report": report,
    }


THRESHOLDS = (0.3, 0.4, 0.5, 0.6, 0.7)


def build_threshold_analysis(y_true, spam_probabilities, thresholds=THRESHOLDS):
    """Compare spam decision thresholds without changing the production model."""
    from sklearn.metrics import precision_recall_fscore_support

    rows = []
    for threshold in thresholds:
        predictions = [int(float(score) >= threshold) for score in spam_probabilities]
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, predictions, labels=[1], average="binary", zero_division=0
        )
        matrix = confusion_matrix(y_true, predictions, labels=[0, 1])
        rows.append({
            "threshold": round(float(threshold), 2),
            "spam_precision": round(float(precision), 4),
            "spam_recall": round(float(recall), 4),
            "spam_f1": round(float(f1), 4),
            "false_positives": int(matrix[0][1]),
            "false_negatives": int(matrix[1][0]),
        })
    return rows


def evaluate_cross_validation(model, texts, labels, max_folds=5):
    """Evaluate out-of-fold probabilities on the training partition only."""
    class_counts = [sum(1 for label in labels if label == target) for target in (0, 1)]
    folds = min(max_folds, min(class_counts))
    if folds < 2:
        raise ValueError("At least two training examples per class are required for cross-validation.")

    splitter = StratifiedKFold(n_splits=folds, shuffle=True, random_state=42)
    probabilities = cross_val_predict(
        model, texts, labels, cv=splitter, method="predict_proba", n_jobs=1
    )
    spam_scores = probabilities[:, 1]
    predictions = [int(float(score) >= 0.5) for score in spam_scores]
    return {
        "method": f"{folds}-fold stratified out-of-fold evaluation",
        "folds": folds,
        "emails": len(labels),
        "accuracy": round(float(accuracy_score(labels, predictions)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(labels, predictions)), 4),
        "threshold_analysis": build_threshold_analysis(labels, spam_scores),
    }


def evaluate_model_candidates(texts, labels, folds=5):
    """Benchmark candidate classifiers with identical stratified CV splits."""
    class_counts = [sum(1 for label in labels if label == target) for target in (0, 1)]
    actual_folds = min(folds, min(class_counts))
    if actual_folds < 2:
        raise ValueError("At least two training examples per class are required for model comparison.")

    candidates = [
        ("Multinomial Naive Bayes", MultinomialNB(alpha=0.35)),
        ("Complement Naive Bayes", ComplementNB(alpha=0.35)),
        ("Logistic Regression", LogisticRegression(max_iter=1000, class_weight=None, random_state=42)),
        ("Linear SVM", LinearSVC(random_state=42)),
    ]
    scoring = {
        "accuracy": "accuracy",
        "balanced_accuracy": "balanced_accuracy",
        "precision": "precision",
        "recall": "recall",
        "f1": "f1",
    }
    splitter = StratifiedKFold(n_splits=actual_folds, shuffle=True, random_state=42)
    results = []
    for name, classifier in candidates:
        pipeline = Pipeline([
            ("tfidf", TfidfVectorizer(
                lowercase=True, stop_words="english", ngram_range=(1, 2),
                min_df=2, max_features=150000, sublinear_tf=True
            )),
            ("classifier", classifier),
        ])
        scores = cross_validate(
            pipeline, texts, labels, cv=splitter, scoring=scoring,
            return_train_score=False, n_jobs=1, error_score="raise"
        )
        results.append({
            "model": name,
            "folds": actual_folds,
            "accuracy": round(float(scores["test_accuracy"].mean()), 4),
            "balanced_accuracy": round(float(scores["test_balanced_accuracy"].mean()), 4),
            "spam_precision": round(float(scores["test_precision"].mean()), 4),
            "spam_recall": round(float(scores["test_recall"].mean()), 4),
            "spam_f1": round(float(scores["test_f1"].mean()), 4),
            "fit_time_seconds_per_fold": round(float(scores["fit_time"].mean()), 3),
        })
    results.sort(key=lambda item: (item["spam_f1"], item["balanced_accuracy"]), reverse=True)
    return {
        "method": f"{actual_folds}-fold stratified cross-validation",
        "emails": len(labels),
        "ranking_metric": "spam_f1_then_balanced_accuracy",
        "results": results,
    }


def main():
    print("Preparing SpamAssassin email corpus...")
    texts, labels = load_data()
    raw_email_count = len(texts)
    texts, labels, deduplication = deduplicate_data(texts, labels)
    if len(texts) < 100:
        raise RuntimeError("Not enough unique, consistently labelled emails remain after deduplication.")
    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=.2, random_state=42, stratify=labels
    )
    fast_mode = os.getenv("SYNVORAITH_FAST_TRAIN", "").strip().lower() in {"1", "true", "yes"}
    max_features = 60000 if fast_mode else 150000
    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True, stop_words="english", ngram_range=(1, 2),
            min_df=2, max_features=max_features, sublinear_tf=True
        )),
        ("classifier", MultinomialNB(alpha=.35)),
    ])
    if fast_mode:
        print("Production build mode: skipping optional cross-validation and model benchmarks.")
        cross_validation = {
            "method": "Skipped during production build to keep free hosting responsive",
            "folds": 0,
            "emails": len(x_train),
            "accuracy": None,
            "balanced_accuracy": None,
            "threshold_analysis": [],
        }
        model_comparison = {
            "method": "Skipped during production build",
            "emails": len(x_train),
            "ranking_metric": "not_run",
            "results": [],
        }
    else:
        print(f"Running stratified cross-validation on {len(x_train)} training emails...")
        cross_validation = evaluate_cross_validation(model, x_train, y_train)
        print("Benchmarking candidate classifiers with identical cross-validation folds...")
        model_comparison = evaluate_model_candidates(x_train, y_train)
    print(f"Training final model on {len(x_train)} emails...")
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    evaluation = build_evaluation_metrics(y_test, pred)
    metrics = {
        "dataset": "Apache SpamAssassin public corpus (historical)",
        "evaluation_method": "stratified single holdout",
        "cross_validation": cross_validation,
        "model_comparison": model_comparison,
        "random_seed": 42,
        "test_fraction": 0.2,
        "training_emails": len(x_train),
        "test_emails": len(x_test),
        "raw_emails": raw_email_count,
        "total_emails": len(texts),
        "deduplication": deduplication,
        "spam_emails": int(sum(labels)),
        "legitimate_emails": int(len(labels)-sum(labels)),
        **evaluation,
    }
    MODELS.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODELS / "spam_model.joblib")
    (MODELS / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Model trained. Holdout accuracy: {metrics['holdout_accuracy']:.1%}")

if __name__ == "__main__":
    main()
