"""
Reproducible Experimental Validation & Benchmark Suite:
1. ML Anomaly Detector Comparison (IsolationForest contamination sweep, LOF, OneClassSVM)
   with zero train/test leakage (StandardScaler & models fit strictly on benign training split).
2. Parser & Normalization Throughput Benchmark (events/sec & error resilience).
3. Live API Latency Benchmark against PostgreSQL 16.
"""
import json
import os
import sys
import time
import urllib.request
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, accuracy_score, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "ml", "training"))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from train_isolation_forest import generate_calibration_flows, FEATURE_ORDER
from app.parsers.engine_parsers import SuricataParser, ZeekParser


def run_ml_experiments():
    df = generate_calibration_flows(seed=42)
    X = df[FEATURE_ORDER].astype(float)
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.30, random_state=42, stratify=y
    )
    X_train_normal = X_train[y_train == 0]

    scaler = StandardScaler()
    X_tr = scaler.fit_transform(X_train_normal)
    X_te = scaler.transform(X_test)

    models = [
        ("IsolationForest (c=0.01)", IsolationForest(n_estimators=150, contamination=0.01, random_state=42, n_jobs=-1)),
        ("IsolationForest (c=0.02, Active)", IsolationForest(n_estimators=150, contamination=0.02, random_state=42, n_jobs=-1)),
        ("IsolationForest (c=0.05)", IsolationForest(n_estimators=150, contamination=0.05, random_state=42, n_jobs=-1)),
        ("IsolationForest (c=0.10)", IsolationForest(n_estimators=150, contamination=0.10, random_state=42, n_jobs=-1)),
        ("LocalOutlierFactor (novelty=True)", LocalOutlierFactor(n_neighbors=20, contamination=0.02, novelty=True)),
        ("OneClassSVM (rbf, nu=0.02)", OneClassSVM(kernel="rbf", nu=0.02, gamma="scale")),
    ]

    results = []
    for name, clf in models:
        t0 = time.perf_counter()
        clf.fit(X_tr)
        train_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        raw_pred = clf.predict(X_te)
        infer_ms = (time.perf_counter() - t1) * 1000.0
        scores = -clf.decision_function(X_te)

        y_pred = np.where(raw_pred == -1, 1, 0)
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
        tn, fp, fn, tp = [int(v) for v in cm.ravel()]
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        results.append({
            "model": name,
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "fpr": round(float(fpr), 4),
            "roc_auc": round(float(roc_auc_score(y_test, scores)), 4),
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "train_ms": round(train_ms, 2),
            "infer_ms_396_samples": round(infer_ms, 2),
        })
    return results


def run_parser_throughput():
    suricata_line = '{"timestamp":"2026-12-06T10:15:02.120000+0000","event_type":"alert","src_ip":"198.51.100.45","src_port":54321,"dest_ip":"192.168.10.25","dest_port":80,"proto":"TCP","app_proto":"http","alert":{"signature":"ET Test","category":"Web","severity":1}}'
    zeek_line = '{"ts":"2026-12-06T10:15:02.115000Z","uid":"C1","id.orig_h":"198.51.100.45","id.orig_p":54321,"id.resp_h":"192.168.10.25","id.resp_p":80,"proto":"tcp","service":"http","duration":0.42}'

    n = 2000
    t0 = time.perf_counter()
    for _ in range(n):
        rec, err = SuricataParser.parse_line(suricata_line)
        assert rec is not None and err is None
    s_sec = time.perf_counter() - t0

    t1 = time.perf_counter()
    for _ in range(n):
        rec, err = ZeekParser.parse_line(zeek_line, log_type="conn")
        assert rec is not None and err is None
    z_sec = time.perf_counter() - t1

    # Malformed resilience test
    bad_lines = ["{broken", "not-json", "12345", "[]"]
    bad_caught = sum(1 for ln in bad_lines if SuricataParser.parse_line(ln)[1] is not None)

    return {
        "suricata_2000_events_sec": round(s_sec, 4),
        "suricata_events_per_sec": round(n / s_sec, 1),
        "zeek_2000_events_sec": round(z_sec, 4),
        "zeek_events_per_sec": round(n / z_sec, 1),
        "malformed_lines_caught": f"{bad_caught}/{len(bad_lines)}",
    }


def run_api_latency():
    req = urllib.request.Request(
        "http://127.0.0.1:8000/api/v1/auth/login",
        data=b"username=admin&password=Admin%401234",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        tok = json.loads(r.read().decode())["access_token"]

    timings = {}
    for ep in [
        "/api/health",
        "/api/v1/dashboard/summary",
        "/api/v1/events?limit=50",
        "/api/v1/alerts?limit=50",
        "/api/v1/analytics/protocols",
        "/api/v1/ml/status",
    ]:
        t0 = time.perf_counter()
        rq = urllib.request.Request(f"http://127.0.0.1:8000{ep}", headers={"Authorization": f"Bearer {tok}"})
        with urllib.request.urlopen(rq, timeout=5) as resp:
            assert resp.status == 200
            _ = resp.read()
        timings[ep] = round((time.perf_counter() - t0) * 1000.0, 2)
    return timings


if __name__ == "__main__":
    report = {
        "dataset_scope": "synthetic_baseline_calibration (924 benign train / 396 stratified test: 360 benign, 36 anomaly)",
        "ml_experiments": run_ml_experiments(),
        "parser_throughput": run_parser_throughput(),
        "api_latency_ms": run_api_latency(),
    }
    print(json.dumps(report, indent=2))
