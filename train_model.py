"""Train and evaluate the PacketScope binary flow classifier."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "benchmark"
MODEL_DIR = ROOT / "model"
CATEGORICAL = ["proto", "service", "state"]
NUMERIC = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "sload", "dload"]
FEATURES = NUMERIC + CATEGORICAL
EXPECTED_SHA256 = {
    "UNSW_NB15_training-set.csv": "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
    "UNSW_NB15_testing-set.csv": "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
}


def read_partition(name: str) -> pd.DataFrame:
    path = DATA / name
    if not path.exists():
        raise SystemExit(f"Missing {path}. See data/benchmark/README.md for the documented source and download instructions.")
    expected = EXPECTED_SHA256.get(name)
    if expected and sha256(path) != expected:
        raise SystemExit(f"Checksum mismatch for {path}. Compare it with data/benchmark/README.md before training.")
    frame = pd.read_csv(path, low_memory=False)
    required = set(FEATURES + ["label"])
    missing = required - set(frame.columns)
    if missing:
        raise SystemExit(f"{name} is missing required columns: {sorted(missing)}")
    for column in NUMERIC:
        frame[column] = pd.to_numeric(frame[column], errors="coerce")
    for column in CATEGORICAL:
        frame[column] = frame[column].fillna("-").astype(str).str.strip().str.lower()
    frame["label"] = pd.to_numeric(frame["label"], errors="coerce")
    frame = frame.dropna(subset=["label"])
    frame["label"] = frame["label"].astype(int)
    return frame


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    train_path = DATA / "UNSW_NB15_training-set.csv"
    test_path = DATA / "UNSW_NB15_testing-set.csv"
    train, test = read_partition(train_path.name), read_partition(test_path.name)
    preprocessor = ColumnTransformer(
        transformers=[
            ("numeric", SimpleImputer(strategy="median", add_indicator=True), NUMERIC),
            ("categorical", Pipeline([
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("onehot", OneHotEncoder(handle_unknown="ignore", min_frequency=25, sparse_output=False)),
            ]), CATEGORICAL),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )
    classifier = HistGradientBoostingClassifier(
        max_iter=120, max_leaf_nodes=31, l2_regularization=1.0,
        class_weight="balanced", early_stopping=True, validation_fraction=0.1,
        n_iter_no_change=12, random_state=42,
    )
    pipeline = Pipeline([("features", preprocessor), ("classifier", classifier)])
    pipeline.fit(train[FEATURES], train["label"])
    decision_threshold = 0.5
    probabilities = pipeline.predict_proba(test[FEATURES])[:, list(pipeline.classes_).index(1)]
    predictions = (probabilities >= decision_threshold).astype(int)
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(test["label"], predictions, labels=[0, 1]).ravel())
    MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump(pipeline, MODEL_DIR / "traffic_classifier.joblib", compress=3)
    metadata = {
        "model_name": "PacketScope Flow Classifier",
        "model_type": "Histogram Gradient Boosting binary flow classifier",
        "model_version": "1.0.0",
        "scikit_learn_version": __import__("sklearn").__version__,
        "threshold": round(decision_threshold, 6),
        "features": FEATURES,
        "feature_names": FEATURES,
        "categorical_features": CATEGORICAL,
        "numeric_features": NUMERIC,
        "target": {"0": "benign", "1": "attack"},
        "dataset": "UNSW-NB15 official train/test partition (third-party mirror, checksum-verified)",
        "dataset_source": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "training_partition_rows": int(len(train)),
        "training_rows": int(len(train)),
        "testing_rows": int(len(test)),
        "training_class_counts": {str(k): int(v) for k, v in train["label"].value_counts().sort_index().items()},
        "testing_class_counts": {str(k): int(v) for k, v in test["label"].value_counts().sort_index().items()},
        "metrics": {
            "accuracy": round(float(accuracy_score(test["label"], predictions)), 6),
            "precision_attack": round(float(precision_score(test["label"], predictions, zero_division=0)), 6),
            "recall_attack": round(float(recall_score(test["label"], predictions, zero_division=0)), 6),
            "f1_attack": round(float(f1_score(test["label"], predictions, zero_division=0)), 6),
            "false_positive_rate": round(fp / max(1, fp + tn), 6),
            "confusion_matrix": {"true_benign": tn, "false_attack_alert": fp, "missed_attack": fn, "detected_attack": tp},
            "report": classification_report(test["label"], predictions, labels=[0, 1], target_names=["benign", "attack"], output_dict=True, zero_division=0),
        },
        "threshold_selection": "Fixed at 0.50 before evaluation; it was not tuned on the separate test partition.",
        "calibration_note": "Probability is a model score; it is not a calibrated real-world attack probability.",
        "cross_dataset_note": "Training/evaluation records are flow-feature rows from UNSW-NB15. Applying this model to packet-capture-derived features is an approximate cross-domain transfer; validate on locally labeled captures before operational use.",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "training_data_sha256": sha256(train_path),
        "testing_data_sha256": sha256(test_path),
    }
    (MODEL_DIR / "model_metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(json.dumps({"model": metadata["model_name"], "training_rows": len(train), "testing_rows": len(test), "metrics": {k: v for k, v in metadata["metrics"].items() if k != "report"}, "saved_to": str(MODEL_DIR)}, indent=2))


if __name__ == "__main__":
    main()
