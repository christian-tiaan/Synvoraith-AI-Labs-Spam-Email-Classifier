from __future__ import annotations
import email, tarfile, urllib.request, json
from email import policy
from pathlib import Path
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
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
    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True, stop_words="english", ngram_range=(1, 2),
            min_df=2, max_features=150000, sublinear_tf=True
        )),
        ("classifier", MultinomialNB(alpha=.35)),
    ])
    print(f"Training on {len(x_train)} emails...")
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    report = classification_report(y_test, pred, target_names=["legitimate", "spam"], output_dict=True)
    metrics = {
        "dataset": "Apache SpamAssassin public corpus (historical)",
        "raw_emails": raw_email_count,
        "total_emails": len(texts),
        "deduplication": deduplication,
        "spam_emails": int(sum(labels)),
        "legitimate_emails": int(len(labels)-sum(labels)),
        "holdout_accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "classification_report": report,
    }
    MODELS.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODELS / "spam_model.joblib")
    (MODELS / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Model trained. Holdout accuracy: {metrics['holdout_accuracy']:.1%}")

if __name__ == "__main__":
    main()
