# ML Datasets & Reproducible Training Guide

This platform supports public academic network-intrusion datasets strictly for **defensive research, anomaly modeling, supervised classification, and offline evaluation** inside `D:\Desktop\Intelligent-NIDS-Platform\ml\datasets\`.

## 1. Primary Dataset: CIC-IDS2017
- **Official Source:** Canadian Institute for Cybersecurity (UNB) — https://www.unb.ca/cic/datasets/ids-2017.html
- **CSV Mirror Used:** https://huggingface.co/datasets/c01dsnap/CIC-IDS2017 (`8` day-split CSV files, `884,645,759` bytes / `843.66 MiB`, `2,830,743` raw flows).
- **Automated Download (to `ml/datasets/raw/cic-ids2017/` without overwriting):**
  ```powershell
  & "D:\Desktop\Intelligent-NIDS-Platform\backend\.venv\Scripts\python.exe" -u "D:\Desktop\Intelligent-NIDS-Platform\ml\training\download_datasets.py"
  ```

## 2. Secondary Dataset: UNSW-NB15
- **Source:** University of New South Wales (UNSW Canberra Cyber) — https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **Support:** `ml/training/prepare_dataset.py --dataset unsw --input <csv_path> --output ml/datasets/cleaned/unsw_prepared.csv`

## 3. Hardware-Safe Reproducible Commands (`8 GB` RAM Windows Laptop)
1. **Chunked Preprocessing (`chunksize=50,000`, `float32`, dedup):**
   ```powershell
   & "D:\Desktop\Intelligent-NIDS-Platform\backend\.venv\Scripts\python.exe" -u "D:\Desktop\Intelligent-NIDS-Platform\ml\training\prepare_dataset.py" --dataset cic2017 --chunksize 50000
   ```
2. **Sequential Dual-Model Training & Fair Comparison:**
   ```powershell
   & "D:\Desktop\Intelligent-NIDS-Platform\backend\.venv\Scripts\python.exe" -u "D:\Desktop\Intelligent-NIDS-Platform\ml\training\train_models.py"
   ```
- **Canonical 10-Feature Runtime Schema (`ml/models/feature_schema.json`):**
  `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `dest_port`, `byte_rate`, `pkt_rate`, `fwd_pkt_len_mean`, `bwd_pkt_len_mean` *(identical across CIC-IDS2017, UNSW-NB15, Suricata `flow`, and Zeek `conn.log`; identifiers `Flow ID`, `Source IP`, `Destination IP`, and `Timestamp` are excluded).*
