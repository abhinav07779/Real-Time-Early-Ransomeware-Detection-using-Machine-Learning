"""Train, evaluate, benchmark, and export LR, Random Forest, and MLP classifiers."""

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from config import (
    BENCHMARK_PATH,
    DATASET_PATH,
    FEATURE_NAMES,
    MODEL_FILENAMES,
    ensure_directories,
)
from ml.generate_dataset import generate_dataset


def build_models(random_state: int = 42) -> dict[str, object]:
    """Create the three supervised classifiers specified in Section III-C."""
    return {
        "logistic_regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    LogisticRegression(
                        solver="lbfgs",
                        C=1.0,
                        max_iter=1000,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=None,
            random_state=random_state,
            n_jobs=1,
        ),
        "mlp": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    MLPClassifier(
                        hidden_layer_sizes=(64, 32),
                        activation="relu",
                        solver="adam",
                        max_iter=400,
                        early_stopping=True,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }


def measure_single_window_latency_ms(
    model: object,
    X_test: np.ndarray,
    iterations: int = 100,
) -> float:
    """Measure average single-window inference latency over `iterations` sequential calls."""
    # Warm-up call
    _ = model.predict_proba(X_test[:1])
    total_ns = 0
    n_rows = len(X_test)
    for idx in range(iterations):
        sample = X_test[idx % n_rows : (idx % n_rows) + 1]
        t0 = time.perf_counter_ns()
        _ = model.predict_proba(sample)
        total_ns += time.perf_counter_ns() - t0
    return round((total_ns / iterations) / 1_000_000.0, 3)


def _downsample_roc(
    fpr: np.ndarray,
    tpr: np.ndarray,
    max_points: int = 60,
) -> list[dict[str, float]]:
    """Reduce ROC curve points cleanly for JSON serialization and Chart.js rendering."""
    if len(fpr) <= max_points:
        indices = np.arange(len(fpr))
    else:
        indices = np.linspace(0, len(fpr) - 1, max_points, dtype=int)
    return [
        {"fpr": round(float(fpr[i]), 4), "tpr": round(float(tpr[i]), 4)}
        for i in indices
    ]


def train_and_benchmark(
    dataset_path: Path = DATASET_PATH,
    benchmark_path: Path = BENCHMARK_PATH,
    seed: int = 42,
) -> dict:
    """Train all three models using stratified 70/30 split and export artifacts."""
    ensure_directories()
    if not dataset_path.exists():
        generate_dataset(output_path=dataset_path, seed=seed)

    df = pd.read_csv(dataset_path)
    X = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=np.int64)

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.30,
        random_state=seed,
        stratify=y,
    )

    models = build_models(random_state=seed)
    results: dict[str, dict] = {}
    display_names = {
        "logistic_regression": "Logistic Regression",
        "random_forest": "Random Forest",
        "mlp": "Neural Net (MLP)",
    }

    for key, model in models.items():
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        y_prob = model.predict_proba(X_test)[:, 1]

        acc = accuracy_score(y_test, y_pred) * 100.0
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        auc = roc_auc_score(y_test, y_prob)
        fpr, tpr, _ = roc_curve(y_test, y_prob)
        cm = confusion_matrix(y_test, y_pred).tolist()
        latency_ms = measure_single_window_latency_ms(model, X_test, iterations=100)

        joblib.dump(model, MODEL_FILENAMES[key])

        results[key] = {
            "key": key,
            "display_name": display_names[key],
            "accuracy_pct": round(float(acc), 2),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1": round(float(f1), 4),
            "roc_auc": round(float(auc), 4),
            "latency_ms": latency_ms,
            "confusion_matrix": cm,
            "roc_curve": _downsample_roc(fpr, tpr),
        }

    payload = {
        "dataset_total": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "features": FEATURE_NAMES,
        "models": results,
    }
    benchmark_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    summary = train_and_benchmark()
    print(
        f"Trained on {summary['train_samples']} samples, "
        f"evaluated on {summary['test_samples']} samples:"
    )
    for item in summary["models"].values():
        print(
            f"  {item['display_name']:<20} | "
            f"Acc: {item['accuracy_pct']:5.2f}% | "
            f"Prec: {item['precision']:.3f} | "
            f"Rec: {item['recall']:.3f} | "
            f"F1: {item['f1']:.3f} | "
            f"AUC: {item['roc_auc']:.4f} | "
            f"Lat: {item['latency_ms']:.3f} ms"
        )
