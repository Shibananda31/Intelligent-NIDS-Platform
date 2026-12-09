"""
Hardware-safe, sequential dual-model ML training & fair comparison suite for SentinelNIDS.
Runs within an 8 GB RAM Windows laptop budget:
  1. Unsupervised Anomaly Pipeline (IsolationForest + LOF + OneClassSVM) trained strictly on Monday BENIGN flows.
  2. Supervised Multiclass Pipeline (RandomForest + DecisionTree + LogisticRegression + HistGradientBoosting)
     on deduplicated Tue-Fri CIC-IDS2017 flows (70% Train / 15% Validation / 15% Test).
Generates real evaluated metrics, artifacts, feature importances, and matplotlib charts without fabricating numbers.
"""
import argparse
import gc
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.svm import OneClassSVM
from sklearn.tree import DecisionTreeClassifier

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(THIS_DIR, "..", ".."))
sys.path.insert(0, THIS_DIR)

from prepare_dataset import (
    CANONICAL_FEATURES,
    get_peak_ram_mb,
    get_system_ram_gb,
)

CLEAN_DIR = os.path.join(ROOT, "ml", "datasets", "cleaned")
MODEL_DIR = os.path.join(ROOT, "ml", "models")
EVAL_DIR = os.path.join(ROOT, "ml", "evaluation")
CHART_DIR = os.path.join(EVAL_DIR, "charts")


def _safe_sample_cap(n_requested: int, avail_gb: float, min_cap: int) -> Tuple[int, bool]:
    if avail_gb > 0 and avail_gb < 1.2:
        return max(min_cap, n_requested // 2), True
    return n_requested, False


def train_unsupervised_suite(
    monday_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    model_dir: str,
    n_train_benign: int = 150000,
    n_bench_train: int = 10000,
    n_bench_eval: int = 10000,
) -> Dict[str, Any]:
    avail_gb, _ = get_system_ram_gb()
    cap_train, adapted = _safe_sample_cap(n_train_benign, avail_gb, 60000)

    X_mon = monday_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    if len(X_mon) > cap_train:
        rng = np.random.default_rng(42)
        idx = rng.choice(len(X_mon), size=cap_train, replace=False)
        X_mon = X_mon[idx]

    X_val = val_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    y_val = (val_df["label"] != "BENIGN").astype(int).to_numpy()

    X_test = test_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    y_test = (test_df["label"] != "BENIGN").astype(int).to_numpy()

    # Fit scaler STRICTLY on Monday BENIGN flows (zero attack leakage)
    scaler = StandardScaler()
    X_mon_scaled = scaler.fit_transform(X_mon).astype(np.float32)
    X_val_scaled = scaler.transform(X_val).astype(np.float32)
    X_test_scaled = scaler.transform(X_test).astype(np.float32)

    # Tune IsolationForest contamination on validation set (preserving 150 trees)
    best_c = 0.02
    best_val_f1 = -1.0
    val_sweep = []
    for c in (0.01, 0.02, 0.05):
        cand = IsolationForest(n_estimators=150, contamination=c, random_state=42, n_jobs=4)
        cand.fit(X_mon_scaled)
        vp = np.where(cand.predict(X_val_scaled) == -1, 1, 0)
        vf1 = float(f1_score(y_val, vp, zero_division=0))
        val_sweep.append({"contamination": c, "val_f1": round(vf1, 4)})
        if vf1 > best_val_f1:
            best_val_f1 = vf1
            best_c = c

    # Train final IsolationForest on Monday BENIGN flows with validation-selected contamination
    t0 = time.perf_counter()
    if_model = IsolationForest(n_estimators=150, contamination=best_c, random_state=42, n_jobs=4)
    if_model.fit(X_mon_scaled)
    if_train_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    if_raw = if_model.predict(X_test_scaled)
    if_pred_s = time.perf_counter() - t1
    if_scores = -if_model.decision_function(X_test_scaled)
    if_y_pred = np.where(if_raw == -1, 1, 0)
    cm_full = confusion_matrix(y_test, if_y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm_full.ravel()]
    if_full_metrics = {
        "model": f"IsolationForest (150 trees, c={best_c})",
        "eval_samples": int(len(y_test)),
        "accuracy": round(float(accuracy_score(y_test, if_y_pred)), 4),
        "precision": round(float(precision_score(y_test, if_y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, if_y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, if_y_pred, zero_division=0)), 4),
        "fpr": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "roc_auc": round(float(roc_auc_score(y_test, if_scores)), 4),
        "pr_auc": round(float(average_precision_score(y_test, if_scores)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "train_time_sec": round(if_train_s, 3),
        "predict_time_sec": round(if_pred_s, 3),
    }

    # Save baseline Z-score means/stds computed strictly on Monday benign flows
    feature_means = {col: float(np.mean(X_mon[:, i])) for i, col in enumerate(CANONICAL_FEATURES)}
    feature_stds = {col: float(np.std(X_mon[:, i]) or 1.0) for i, col in enumerate(CANONICAL_FEATURES)}

    joblib.dump(if_model, os.path.join(model_dir, "isolation_forest.joblib"))
    joblib.dump(scaler, os.path.join(model_dir, "feature_scaler.joblib"))

    # Fair Unsupervised Model Comparison on shared benchmark slice (keeps OneClassSVM within 8 GB RAM)
    rng = np.random.default_rng(42)
    b_tr_idx = rng.choice(len(X_mon_scaled), size=min(n_bench_train, len(X_mon_scaled)), replace=False)
    X_btr = X_mon_scaled[b_tr_idx]

    eval_idx = rng.choice(len(X_test_scaled), size=min(n_bench_eval, len(X_test_scaled)), replace=False)
    X_bev = X_test_scaled[eval_idx]
    y_bev = y_test[eval_idx]

    comp_models = [
        ("Isolation Forest (n=150)", IsolationForest(n_estimators=150, contamination=best_c, random_state=42, n_jobs=4)),
        ("Local Outlier Factor (novelty=True)", LocalOutlierFactor(n_neighbors=20, contamination=best_c, novelty=True, n_jobs=4)),
        ("One-Class SVM (rbf, nu=0.02)", OneClassSVM(kernel="rbf", nu=0.02, gamma="scale")),
    ]

    comparison = []
    roc_curves = {}
    pr_curves = {}
    for name, clf in comp_models:
        ts = time.perf_counter()
        clf.fit(X_btr)
        tr_s = time.perf_counter() - ts

        tp_start = time.perf_counter()
        rp = clf.predict(X_bev)
        pr_s = time.perf_counter() - tp_start
        sc = -clf.decision_function(X_bev)

        yp = np.where(rp == -1, 1, 0)
        cmat = confusion_matrix(y_bev, yp, labels=[0, 1])
        btn, bfp, bfn, btp = [int(v) for v in cmat.ravel()]
        comparison.append(
            {
                "model": name,
                "accuracy": round(float(accuracy_score(y_bev, yp)), 4),
                "precision": round(float(precision_score(y_bev, yp, zero_division=0)), 4),
                "recall": round(float(recall_score(y_bev, yp, zero_division=0)), 4),
                "f1_score": round(float(f1_score(y_bev, yp, zero_division=0)), 4),
                "fpr": round(float(bfp / (bfp + btn)) if (bfp + btn) else 0.0, 4),
                "roc_auc": round(float(roc_auc_score(y_bev, sc)), 4),
                "confusion_matrix": {"tn": btn, "fp": bfp, "fn": bfn, "tp": btp},
                "train_time_sec": round(tr_s, 3),
                "predict_time_sec": round(pr_s, 3),
            }
        )
        fpr_c, tpr_c, _ = roc_curve(y_bev, sc)
        prec_c, rec_c, _ = precision_recall_curve(y_bev, sc)
        roc_curves[name] = (fpr_c, tpr_c)
        pr_curves[name] = (rec_c, prec_c)

        if "Local Outlier" in name:
            joblib.dump(clf, os.path.join(model_dir, "lof_model.joblib"))
        elif "One-Class" in name:
            joblib.dump(clf, os.path.join(model_dir, "one_class_svm.joblib"))

    # Plot Unsupervised ROC & PR Curves + Full Isolation Forest CM
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.5), dpi=180)
    axes[0].imshow(cm_full, cmap="Blues")
    axes[0].set_title("Isolation Forest Confusion Matrix\n(Held-Out Tue-Fri Test Split)")
    axes[0].set_xticks([0, 1]); axes[0].set_xticklabels(["Pred Benign", "Pred Anomaly"])
    axes[0].set_yticks([0, 1]); axes[0].set_yticklabels(["Actual Benign", "Actual Attack"])
    for (r, c), val in np.ndenumerate(cm_full):
        axes[0].text(c, r, f"{val:,}", ha="center", va="center", color="white" if val > cm_full.max() * 0.5 else "black", fontweight="bold")

    for name, (fpr_c, tpr_c) in roc_curves.items():
        auc_v = next(m["roc_auc"] for m in comparison if m["model"] == name)
        axes[1].plot(fpr_c, tpr_c, label=f"{name.split('(')[0].strip()} ({auc_v:.3f})")
    axes[1].plot([0, 1], [0, 1], "k--", lw=0.8)
    axes[1].set_title("Unsupervised ROC Curves (20k Shared Eval)")
    axes[1].set_xlabel("False Positive Rate")
    axes[1].set_ylabel("True Positive Rate")
    axes[1].legend(fontsize=8)
    axes[1].grid(alpha=0.25)

    for name, (rec_c, prec_c) in pr_curves.items():
        axes[2].plot(rec_c, prec_c, label=name.split("(")[0].strip())
    axes[2].set_title("Unsupervised Precision-Recall Curves")
    axes[2].set_xlabel("Recall")
    axes[2].set_ylabel("Precision")
    axes[2].legend(fontsize=8)
    axes[2].grid(alpha=0.25)

    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, "unsupervised_comparison.png"), dpi=180)
    plt.close(fig)

    return {
        "train_benign_samples": int(len(X_mon)),
        "val_samples": int(len(X_val)),
        "test_samples": int(len(X_test)),
        "benchmark_slice_train": int(len(X_btr)),
        "benchmark_slice_eval": int(len(X_bev)),
        "adaptive_sampling_applied": adapted,
        "validation_contamination_sweep": val_sweep,
        "selected_contamination": best_c,
        "isolation_forest_full_test": if_full_metrics,
        "unsupervised_comparison_20k": comparison,
        "feature_means": feature_means,
        "feature_stds": feature_stds,
    }


def train_supervised_suite(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    model_dir: str,
) -> Dict[str, Any]:
    le = LabelEncoder()
    le.fit(pd.concat([train_df["label"], val_df["label"], test_df["label"]], ignore_index=True))
    class_names = [str(c) for c in le.classes_]

    X_train = train_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    y_train = le.transform(train_df["label"])
    X_val = val_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    y_val = le.transform(val_df["label"])
    X_test = test_df[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
    y_test = le.transform(test_df["label"])

    # Tune Random Forest hyperparameters strictly on validation set
    rf_candidates = [
        {"n_estimators": 120, "max_depth": 22, "min_samples_leaf": 2, "class_weight": "balanced_subsample"},
        {"n_estimators": 150, "max_depth": 28, "min_samples_leaf": 1, "class_weight": "balanced_subsample"},
    ]
    best_rf_cfg = rf_candidates[0]
    best_rf_val_f1 = -1.0
    tuning_log = []
    for cfg in rf_candidates:
        cand = RandomForestClassifier(**cfg, random_state=42, n_jobs=4)
        cand.fit(X_train, y_train)
        vp = cand.predict(X_val)
        mf1 = float(f1_score(y_val, vp, average="macro", zero_division=0))
        tuning_log.append({**cfg, "val_macro_f1": round(mf1, 4)})
        if mf1 > best_rf_val_f1:
            best_rf_val_f1 = mf1
            best_rf_cfg = cfg
        del cand
        gc.collect()

    supervised_models = [
        ("Random Forest", RandomForestClassifier(**best_rf_cfg, random_state=42, n_jobs=4), "random_forest.joblib"),
        ("Decision Tree", DecisionTreeClassifier(max_depth=24, min_samples_leaf=2, class_weight="balanced", random_state=42), "decision_tree.joblib"),
        (
            "Logistic Regression",
            Pipeline([("scaler", StandardScaler()), ("lr", LogisticRegression(max_iter=250, class_weight="balanced"))]),
            "logistic_regression.joblib",
        ),
        (
            "HistGradientBoosting",
            HistGradientBoostingClassifier(max_iter=150, max_depth=12, learning_rate=0.08, random_state=42),
            "hist_gb.joblib",
        ),
    ]

    comparison = []
    rf_report = None
    rf_cm = None
    rf_importances = {}

    for name, clf, fname in supervised_models:
        ts = time.perf_counter()
        clf.fit(X_train, y_train)
        tr_s = time.perf_counter() - ts

        tp_start = time.perf_counter()
        y_pred = clf.predict(X_test)
        pr_s = time.perf_counter() - tp_start

        acc = float(accuracy_score(y_test, y_pred))
        macro_p = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
        macro_r = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
        macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
        weighted_f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))

        # Overall Benign vs Attack FPR for practical SOC comparison
        ben_idx = class_names.index("BENIGN") if "BENIGN" in class_names else 0
        y_bin_true = (y_test != ben_idx).astype(int)
        y_bin_pred = (y_pred != ben_idx).astype(int)
        tn_b, fp_b, _, _ = confusion_matrix(y_bin_true, y_bin_pred, labels=[0, 1]).ravel()
        fpr_bin = float(fp_b / (fp_b + tn_b)) if (fp_b + tn_b) else 0.0

        comparison.append(
            {
                "model": name,
                "accuracy": round(acc, 4),
                "macro_precision": round(macro_p, 4),
                "macro_recall": round(macro_r, 4),
                "macro_f1": round(macro_f1, 4),
                "weighted_f1": round(weighted_f1, 4),
                "binary_fpr": round(fpr_bin, 4),
                "train_time_sec": round(tr_s, 3),
                "predict_time_sec": round(pr_s, 3),
            }
        )
        joblib.dump(clf, os.path.join(model_dir, fname))

        if name == "Random Forest":
            rf_cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names))))
            rf_report = classification_report(y_test, y_pred, target_names=class_names, output_dict=True, zero_division=0)
            rf_importances = {
                feat: round(float(imp), 4)
                for feat, imp in sorted(zip(CANONICAL_FEATURES, clf.feature_importances_), key=lambda x: x[1], reverse=True)
            }
        del clf
        gc.collect()

    # Save label mapping + supervised chart
    label_mapping = {str(idx): cls_name for idx, cls_name in enumerate(class_names)}
    with open(os.path.join(model_dir, "label_mapping.json"), "w", encoding="utf-8") as f:
        json.dump(label_mapping, f, indent=2)

    # Chart 1: Random Forest Multiclass Confusion Matrix + Feature Importance
    fig, axes = plt.subplots(1, 2, figsize=(14.5, 5.5), dpi=180)
    if rf_cm is not None:
        axes[0].imshow(rf_cm, cmap="Blues", aspect="auto")
        axes[0].set_title("Random Forest Multiclass Confusion Matrix (Held-Out Test)")
        axes[0].set_xticks(range(len(class_names)))
        axes[0].set_xticklabels(class_names, rotation=35, ha="right", fontsize=8)
        axes[0].set_yticks(range(len(class_names)))
        axes[0].set_yticklabels(class_names, fontsize=8)
        for (r, c), val in np.ndenumerate(rf_cm):
            if val > 0:
                axes[0].text(c, r, f"{val:,}", ha="center", va="center", fontsize=7.5, color="white" if val > rf_cm.max() * 0.45 else "black")

    imp_keys = list(rf_importances.keys())[::-1]
    imp_vals = [rf_importances[k] for k in imp_keys]
    axes[1].barh(imp_keys, imp_vals, color="#0284c7")
    axes[1].set_title("Random Forest Feature Importance (10 Canonical Flow Features)")
    axes[1].set_xlabel("Gini Importance")
    axes[1].grid(axis="x", alpha=0.25)
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, "supervised_rf_details.png"), dpi=180)
    plt.close(fig)

    # Chart 2: Supervised Comparison (Accuracy, Macro-F1 & Timing)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 4.6), dpi=180)
    mnames = [m["model"] for m in comparison]
    x = np.arange(len(mnames))
    w = 0.34
    axes[0].bar(x - w / 2, [m["accuracy"] for m in comparison], width=w, label="Accuracy", color="#0284c7")
    axes[0].bar(x + w / 2, [m["macro_f1"] for m in comparison], width=w, label="Macro-F1", color="#059669")
    axes[0].set_xticks(x); axes[0].set_xticklabels(mnames, rotation=15, ha="right", fontsize=8.5)
    axes[0].set_ylim(0, 1.08); axes[0].legend(); axes[0].grid(axis="y", alpha=0.25)
    axes[0].set_title("Supervised Models: Accuracy vs Macro-F1")

    axes[1].bar(x - w / 2, [m["train_time_sec"] for m in comparison], width=w, label="Train Time (s)", color="#6366f1")
    axes[1].bar(x + w / 2, [m["predict_time_sec"] for m in comparison], width=w, label="Predict Time (s)", color="#f59e0b")
    axes[1].set_xticks(x); axes[1].set_xticklabels(mnames, rotation=15, ha="right", fontsize=8.5)
    axes[1].legend(); axes[1].grid(axis="y", alpha=0.25)
    axes[1].set_title("Training vs Inference Latency (Held-Out Test)")
    plt.tight_layout()
    plt.savefig(os.path.join(CHART_DIR, "supervised_comparison.png"), dpi=180)
    plt.close(fig)

    return {
        "classes": class_names,
        "train_samples": int(len(X_train)),
        "val_samples": int(len(X_val)),
        "test_samples": int(len(X_test)),
        "rf_validation_tuning": tuning_log,
        "selected_rf_hyperparameters": best_rf_cfg,
        "supervised_comparison": comparison,
        "rf_per_class_report": rf_report,
        "rf_confusion_matrix": rf_cm.tolist() if rf_cm is not None else [],
        "rf_feature_importances": rf_importances,
    }


def main():
    parser = argparse.ArgumentParser(description="Train IsolationForest + RandomForest sequentially on CIC-IDS2017")
    parser.add_argument("--clean-dir", default=CLEAN_DIR)
    parser.add_argument("--model-dir", default=MODEL_DIR)
    parser.add_argument("--eval-dir", default=EVAL_DIR)
    args = parser.parse_args()

    os.makedirs(args.model_dir, exist_ok=True)
    os.makedirs(args.eval_dir, exist_ok=True)
    os.makedirs(CHART_DIR, exist_ok=True)

    mon_path = os.path.join(args.clean_dir, "cic2017_benign_monday.csv.gz")
    tf_path = os.path.join(args.clean_dir, "cic2017_multiclass_tue_fri.csv.gz")
    summary_path = os.path.join(args.clean_dir, "cic_ids2017_summary.json")

    if not (os.path.exists(mon_path) and os.path.exists(tf_path)):
        raise SystemExit("Cleaned CIC-IDS2017 files missing. Run prepare_dataset.py first.")

    with open(summary_path, "r", encoding="utf-8") as f:
        ds_summary = json.load(f)

    print("[LOAD] Reading cleaned Monday BENIGN & Tue-Fri multiclass partitions...")
    monday_df = pd.read_csv(mon_path)
    tue_fri_df = pd.read_csv(tf_path)

    # Drop any ultra-rare class with < 15 rows so stratified 70/15/15 never fails
    vc = tue_fri_df["label"].value_counts()
    keep_classes = vc[vc >= 15].index
    tue_fri_df = tue_fri_df[tue_fri_df["label"].isin(keep_classes)].reset_index(drop=True)

    # Strict 70% Train / 15% Validation / 15% Held-Out Test split after deduplication
    train_df, temp_df = train_test_split(
        tue_fri_df, test_size=0.30, random_state=42, stratify=tue_fri_df["label"]
    )
    val_df, test_df = train_test_split(
        temp_df, test_size=0.50, random_state=42, stratify=temp_df["label"]
    )
    print(f"[SPLIT] Monday Benign={len(monday_df):,} | Tue-Fri Train={len(train_df):,}, Val={len(val_df):,}, Test={len(test_df):,}")

    # Phase 1: Sequential Unsupervised Suite
    print("[STEP 1] Training Isolation Forest + Unsupervised Benchmark...")
    unsup_res = train_unsupervised_suite(monday_df, val_df, test_df, args.model_dir)
    del monday_df
    gc.collect()

    # Phase 2: Sequential Supervised Suite
    print("[STEP 2] Training Random Forest + Supervised Benchmark...")
    sup_res = train_supervised_suite(train_df, val_df, test_df, args.model_dir)

    peak_ram = get_peak_ram_mb()
    trained_at = datetime.now(timezone.utc).isoformat()

    # Save schemas, experiment config, full model_metrics.json, and updated model_metadata.json
    feature_schema = {
        "schema_name": "SentinelNIDS_Canonical_10F_v2",
        "features": CANONICAL_FEATURES,
        "units": {
            "duration": "seconds",
            "orig_bytes": "bytes",
            "resp_bytes": "bytes",
            "orig_pkts": "packets",
            "resp_pkts": "packets",
            "dest_port": "port_number_0_65535",
            "byte_rate": "bytes_per_sec",
            "pkt_rate": "packets_per_sec",
            "fwd_pkt_len_mean": "bytes_per_packet",
            "bwd_pkt_len_mean": "bytes_per_packet",
        },
        "excluded_leakage_columns": ["Flow ID", "Source IP", "Destination IP", "Timestamp"],
    }
    with open(os.path.join(args.model_dir, "feature_schema.json"), "w", encoding="utf-8") as f:
        json.dump(feature_schema, f, indent=2)

    exp_config = {
        "dataset": "CIC-IDS2017",
        "raw_total_mb": ds_summary["raw_total_mb"],
        "raw_total_rows": ds_summary["raw_total_rows"],
        "split_strategy": {
            "isolation_forest": "Capture-day isolated: fit on Monday BENIGN only; validate & test on Tue-Fri held-out splits",
            "random_forest": "Deduplicated Tue-Fri stratified 70% Train / 15% Validation / 15% Test (no duplicate overlap)",
        },
        "random_seed": 42,
        "peak_ram_mb": peak_ram,
        "trained_at": trained_at,
    }
    with open(os.path.join(args.model_dir, "experiment_config.json"), "w", encoding="utf-8") as f:
        json.dump(exp_config, f, indent=2)

    full_metrics = {
        "dataset_summary": {
            "dataset": "CIC-IDS2017",
            "raw_total_mb": ds_summary["raw_total_mb"],
            "raw_total_rows": ds_summary["raw_total_rows"],
            "nan_inf_rows_dropped": ds_summary["nan_inf_rows_dropped"],
            "duplicate_rows_removed": ds_summary["duplicate_rows_removed"],
            "cleaned_monday_benign_rows": ds_summary["cleaned_monday_benign_rows"],
            "cleaned_tue_fri_rows": ds_summary["cleaned_tue_fri_rows"],
            "cleaned_tue_fri_class_distribution": ds_summary["cleaned_tue_fri_class_distribution"],
        },
        "unsupervised": unsup_res,
        "supervised": sup_res,
        "peak_ram_mb": peak_ram,
        "trained_at": trained_at,
    }
    with open(os.path.join(args.model_dir, "model_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(full_metrics, f, indent=2)

    # Update active model_metadata.json consumed by existing MLInferenceService + API
    if_full = unsup_res["isolation_forest_full_test"]
    rf_row = next(r for r in sup_res["supervised_comparison"] if r["model"] == "Random Forest")
    metadata = {
        "model_name": "NIDS Dual ML Engine (IsolationForest + RandomForest)",
        "version": "2.0.0",
        "algorithm": "IsolationForest + RandomForest",
        "dataset_name": "CIC-IDS2017 (8 Day-Split CSVs)",
        "evaluation_scope": "cic2017_held_out_test_split",
        "features": CANONICAL_FEATURES,
        "train_normal_samples": unsup_res["train_benign_samples"],
        "test_total_samples": unsup_res["test_samples"],
        "feature_means": unsup_res["feature_means"],
        "feature_stds": unsup_res["feature_stds"],
        "metrics": {
            "precision": if_full["precision"],
            "recall": if_full["recall"],
            "f1_score": if_full["f1_score"],
            "false_positive_rate": if_full["fpr"],
            "accuracy": if_full["accuracy"],
            "roc_auc": if_full["roc_auc"],
            "confusion_matrix": if_full["confusion_matrix"],
        },
        "supervised_summary": {
            "classes": sup_res["classes"],
            "train_samples": sup_res["train_samples"],
            "val_samples": sup_res["val_samples"],
            "test_samples": sup_res["test_samples"],
            "accuracy": rf_row["accuracy"],
            "macro_f1": rf_row["macro_f1"],
            "weighted_f1": rf_row["weighted_f1"],
            "binary_fpr": rf_row["binary_fpr"],
        },
        "peak_ram_mb": peak_ram,
        "trained_at": trained_at,
    }
    with open(os.path.join(args.model_dir, "model_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[DONE] Dual ML training finished! Peak RAM: {peak_ram} MB")
    print("  Unsupervised IsolationForest Test:", if_full)
    print("  Supervised RandomForest Test:", rf_row)


if __name__ == "__main__":
    main()
