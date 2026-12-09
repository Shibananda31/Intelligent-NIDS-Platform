# SentinelNIDS Dual ML Evaluation & Model Comparison Report (CIC-IDS2017)

All values below are directly measured from executing [prepare_dataset.py](../training/prepare_dataset.py) and [train_models.py](../training/train_models.py) on **CIC-IDS2017** (`D:\Desktop\Intelligent-NIDS-Platform\`).

---

## 1. Hardware & Dataset Audit Summary
- **Hardware:** Intel Core i5 12th Gen, `7.69 GB` physical RAM (`~0.7 GB` free before training), `66.77 GB` free on `D:`. Models ran **CPU sequentially** with adaptive sampling (`Peak RAM = 305.18 MB`).
- **Raw Dataset (`8` CSVs):** `843.66 MiB` (`884,645,759` bytes), `2,830,743` raw flows (`0` NaN/Inf rows dropped, `595,231` duplicate rows removed).
- **Cleaned Disjoint Partitions:**
  - **Monday BENIGN Pool (`Isolation Forest` training):** `180,000` unique BENIGN flows (`75,000` fit under `<1.2 GB` free-RAM guardrail).
  - **Tue–Fri Multiclass Pool (`326,469` flows across 8 classes):** Stratified deduplicated split → **Train:** `228,528` (`70%`) | **Validation:** `48,970` (`15%`) | **Held-Out Test:** `48,971` (`15%`).
- **Runtime-Compatible Features (`10`):** `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `dest_port`, `byte_rate`, `pkt_rate`, `fwd_pkt_len_mean`, `bwd_pkt_len_mean`.

---

## 2. Unsupervised Anomaly Detection Comparison
Fit strictly on **Monday BENIGN** traffic (`10,000` shared train / `10,000` held-out Tue–Fri evaluation slice to keep `O(n²)` `One-Class SVM` safe on 8 GB RAM):

| Model | Accuracy | Precision | Recall | F1-Score | FPR | ROC-AUC | Train (s) | Predict (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest (`n=150, c=0.05`)** | `0.4890` | `0.0423` | `0.0067` | `0.0116` | `0.1226` | `0.6717` | `0.328` | `0.059` |
| **Local Outlier Factor (`novelty=True`)** | `0.5797` | `0.5912` | `0.1874` | `0.2846` | `0.1044` | `0.6903` | `0.130` | `0.137` |
| **One-Class SVM (`rbf, nu=0.02`)** | `0.6237` | `0.6766` | `0.2997` | `0.4154` | `0.1154` | `0.6905` | `0.147` | `0.150` |

- **Full Isolation Forest (`75,000` Monday benign train / `48,971` held-out test):** `ROC-AUC = 0.6693`, `PR-AUC = 0.5304`, `TP=126`, `FP=3,408`, `TN=23,592`, `FN=21,845` (`train=1.463s`, `predict=0.390s`).
- **Observation:** Many CIC-IDS2017 attacks (`PortScan`, single-packet `DDoS`) resemble tiny normal TCP handshakes numerically when viewed without attack labels, explaining why unsupervised outlier models alone achieve `~0.67–0.69` ROC-AUC.

---

## 3. Supervised Multiclass Classification Comparison
Evaluated on identical `228,528` Train / `48,970` Val / `48,971` Test partitions across 8 classes (`BENIGN`, `Bot`, `Brute Force`, `DDoS`, `DoS`, `Infiltration`, `PortScan`, `Web Attack`):

| Model | Accuracy | Macro Prec | Macro Recall | Macro F1 | Weighted F1 | Binary FPR | Train (s) | Predict (s) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Random Forest (`120 trees, balanced_subsample`)** | `0.9928` | `0.9215` | `0.9609` | **`0.9349`** | `0.9932` | `0.0109` | `15.515` | `0.277` |
| **Decision Tree (`max_depth=24, balanced`)** | `0.9930` | `0.9297` | `0.9542` | `0.9376` | `0.9933` | `0.0097` | `2.029` | `0.007` |
| **HistGradientBoosting (`max_iter=150`)** | `0.9927` | `0.8842` | `0.8547` | `0.8567` | `0.9927` | `0.0072` | `4.652` | `0.156` |
| **Logistic Regression (`StandardScaler, balanced`)** | `0.7390` | `0.5816` | `0.8609` | `0.5740` | `0.8026` | `0.4253` | `80.643` | `0.015` |

- **Random Forest Highest Feature Importances:** `dest_port` (`0.228`), `orig_bytes` (`0.128`), `fwd_pkt_len_mean` (`0.106`), `byte_rate` (`0.095`), `bwd_pkt_len_mean` (`0.094`).
- **Conclusion:** Random Forest delivers strong multiclass attack categorization (`99.28%` accuracy, `93.49%` Macro-F1, `1.09%` binary FPR) with fast `0.277s` batch inference, while Isolation Forest stays focused on unlabelled statistical anomaly detection.

Charts generated in `ml/evaluation/charts/`:
- `unsupervised_comparison.png`
- `supervised_rf_details.png`
- `supervised_comparison.png`
