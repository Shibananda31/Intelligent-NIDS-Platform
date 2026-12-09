"""
Trains and evaluates the Scikit-learn Isolation Forest anomaly-detection baseline.
Keeps training strictly separate from production ingestion and avoids train/test leakage:
  - StandardScaler is fit ONLY on the training split of benign flows.
  - IsolationForest is fit ONLY on the scaled benign training split.
  - Evaluation computes Precision, Recall, F1, Confusion Matrix, and FPR on the held-out test split.
"""
import argparse
import json
import os
from datetime import datetime, timezone
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

FEATURE_ORDER = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "src_port",
    "dest_port",
    "proto_code",
]


def generate_calibration_flows(seed: int = 42) -> pd.DataFrame:
    """
    Generates statistical calibration profiles (clearly tagged synthetic_baseline_calibration)
    when public dataset CSVs are not yet downloaded locally.
    """
    rng = np.random.default_rng(seed)
    n_normal = 1200
    n_anom = 120

    normal = pd.DataFrame({
        "duration": rng.uniform(0.02, 4.5, n_normal),
        "orig_bytes": rng.normal(950, 420, n_normal).clip(40, 6000),
        "resp_bytes": rng.normal(4800, 2600, n_normal).clip(60, 25000),
        "orig_pkts": rng.integers(2, 24, n_normal).astype(float),
        "resp_pkts": rng.integers(2, 30, n_normal).astype(float),
        "src_port": rng.integers(32768, 61000, n_normal).astype(float),
        "dest_port": rng.choice([80.0, 443.0, 53.0, 22.0], size=n_normal, p=[0.25, 0.50, 0.20, 0.05]),
        "proto_code": rng.choice([6.0, 17.0], size=n_normal, p=[0.80, 0.20]),
        "label": 0,
    })

    # Anomalous profiles: large outbound exfiltration-like bursts or long-duration high-packet scans
    anom = pd.DataFrame({
        "duration": rng.uniform(120.0, 600.0, n_anom),
        "orig_bytes": rng.uniform(5_000_000, 35_000_000, n_anom),
        "resp_bytes": rng.uniform(200, 4000, n_anom),
        "orig_pkts": rng.integers(5000, 25000, n_anom).astype(float),
        "resp_pkts": rng.integers(5, 80, n_anom).astype(float),
        "src_port": rng.integers(32768, 61000, n_anom).astype(float),
        "dest_port": rng.choice([4444.0, 8443.0, 31337.0, 9001.0], size=n_anom),
        "proto_code": 6.0,
        "label": 1,
    })

    return pd.concat([normal, anom], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def train_and_evaluate(dataset_path: str | None, model_dir: str, eval_dir: str) -> dict:
    os.makedirs(model_dir, exist_ok=True)
    os.makedirs(eval_dir, exist_ok=True)

    if dataset_path and os.path.exists(dataset_path):
        df = pd.read_csv(dataset_path)
        dataset_name = os.path.basename(dataset_path)
        eval_scope = "public_dataset_test"
    else:
        df = generate_calibration_flows()
        dataset_name = "synthetic_baseline_calibration"
        eval_scope = "baseline_calibration_only"

    X = df[FEATURE_ORDER].astype(float)
    y = df["label"].astype(int)

    # Stratified split BEFORE fitting any scaler or model (no data leakage)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )

    # Fit Isolation Forest strictly on normal (label == 0) flows in training set
    X_train_normal = X_train[y_train == 0]

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_normal)
    X_test_scaled = scaler.transform(X_test)

    model = IsolationForest(
        n_estimators=150,
        contamination=0.02,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train_scaled)

    # IsolationForest outputs -1 for anomaly (1) and 1 for normal (0)
    raw_preds = model.predict(X_test_scaled)
    y_pred = np.where(raw_preds == -1, 1, 0)

    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    # Save scaler feature baseline stats for explainable runtime z-score contributions
    feature_means = {col: float(X_train_normal[col].mean()) for col in FEATURE_ORDER}
    feature_stds = {col: float(X_train_normal[col].std() or 1.0) for col in FEATURE_ORDER}

    metadata = {
        "model_name": "NIDS Isolation Forest Baseline",
        "version": "1.0.0",
        "algorithm": "IsolationForest",
        "dataset_name": dataset_name,
        "evaluation_scope": eval_scope,
        "features": FEATURE_ORDER,
        "train_normal_samples": int(len(X_train_normal)),
        "test_total_samples": int(len(X_test)),
        "feature_means": feature_means,
        "feature_stds": feature_stds,
        "metrics": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        },
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    joblib.dump(model, os.path.join(model_dir, "isolation_forest.joblib"))
    joblib.dump(scaler, os.path.join(model_dir, "feature_scaler.joblib"))
    with open(os.path.join(model_dir, "model_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    report_md = f"""# ML Anomaly Detection Evaluation Report

- **Model:** {metadata['model_name']} (`v{metadata['version']}`)
- **Algorithm:** `{metadata['algorithm']}` (Scikit-learn)
- **Dataset:** `{dataset_name}`
- **Evaluation Scope:** `{eval_scope}`
- **Trained At:** `{metadata['trained_at']}`

## Split Summary (Zero Leakage)
- Training normal-only samples (scaler + Isolation Forest fit): `{metadata['train_normal_samples']}`
- Held-out stratified test samples: `{metadata['test_total_samples']}`

## Held-Out Test Metrics
| Metric | Value |
| :--- | :---: |
| **Precision** | `{metadata['metrics']['precision']}` |
| **Recall** | `{metadata['metrics']['recall']}` |
| **F1-Score** | `{metadata['metrics']['f1_score']}` |
| **False Positive Rate (FPR)** | `{metadata['metrics']['false_positive_rate']}` |

## Confusion Matrix
| | Predicted Normal (0) | Predicted Anomaly (1) |
| :--- | :---: | :---: |
| **Actual Normal (0)** | TN = {tn} | FP = {fp} |
| **Actual Anomaly (1)** | FN = {fn} | TP = {tp} |

> **Scope Note:** Anomaly predictions indicate statistical deviation from baseline flows for analyst investigation, not guaranteed proof of a cyberattack. Public dataset or baseline calibration metrics may differ from live network deployments.
"""
    with open(os.path.join(eval_dir, "evaluation_report.md"), "w", encoding="utf-8") as f:
        f.write(report_md)

    print(json.dumps(metadata["metrics"], indent=2))
    return metadata


if __name__ == "__main__":
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default=os.path.join(root, "datasets", "prepared_flows.csv"))
    parser.add_argument("--model-dir", default=os.path.join(root, "models"))
    parser.add_argument("--eval-dir", default=os.path.join(root, "evaluation"))
    args = parser.parse_args()
    train_and_evaluate(args.dataset, args.model_dir, args.eval_dir)
