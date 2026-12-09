# ML Anomaly Detection Evaluation Report

- **Model:** NIDS Isolation Forest Baseline (`v1.0.0`)
- **Algorithm:** `IsolationForest` (Scikit-learn)
- **Dataset:** `synthetic_baseline_calibration`
- **Evaluation Scope:** `baseline_calibration_only`
- **Trained At:** `2026-12-06T21:59:06.915655+00:00`

## Split Summary (Zero Leakage)
- Training normal-only samples (scaler + Isolation Forest fit): `840`
- Held-out stratified test samples: `396`

## Held-Out Test Metrics
| Metric | Value |
| :--- | :---: |
| **Precision** | `0.8421` |
| **Recall** | `0.8889` |
| **F1-Score** | `0.8649` |
| **False Positive Rate (FPR)** | `0.0167` |

## Confusion Matrix
| | Predicted Normal (0) | Predicted Anomaly (1) |
| :--- | :---: | :---: |
| **Actual Normal (0)** | TN = 354 | FP = 6 |
| **Actual Anomaly (1)** | FN = 4 | TP = 32 |

> **Scope Note:** Anomaly predictions indicate statistical deviation from baseline flows for analyst investigation, not guaranteed proof of a cyberattack. Public dataset or baseline calibration metrics may differ from live network deployments.
