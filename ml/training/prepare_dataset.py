"""
Hardware-safe, chunked streaming preprocessor for CIC-IDS2017 and UNSW-NB15 CSV datasets.
Runs within an 8 GB RAM budget on Windows using compact float32 buffers and 64-bit row deduplication.
Never overwrites raw datasets under ml/datasets/raw/.
"""
import argparse
import ctypes
import gc
import gzip
import hashlib
import json
import os
import time
from collections import Counter
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_CIC_RAW_DIR = os.path.join(ROOT, "ml", "datasets", "raw", "cic-ids2017")
DEFAULT_CLEAN_DIR = os.path.join(ROOT, "ml", "datasets", "cleaned")

# Canonical 10-feature runtime schema compatible with CIC-IDS2017, UNSW-NB15, Suricata flow, and Zeek conn.log
CANONICAL_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "dest_port",
    "byte_rate",
    "pkt_rate",
    "fwd_pkt_len_mean",
    "bwd_pkt_len_mean",
]

IDENTIFIER_COLUMNS = {
    "flow id",
    "source ip",
    "src ip",
    "destination ip",
    "dst ip",
    "timestamp",
    "id",
}


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_system_ram_gb() -> Tuple[float, float]:
    """Returns (available_gb, total_gb) on Windows."""
    stat = _MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return round(stat.ullAvailPhys / (1024**3), 2), round(stat.ullTotalPhys / (1024**3), 2)
    return 0.0, 0.0


def get_peak_ram_mb() -> float:
    """Returns peak working set memory of current process in MB."""
    pmc = _PROCESS_MEMORY_COUNTERS()
    pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
    kernel32 = ctypes.windll.kernel32
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    h_proc = kernel32.GetCurrentProcess()
    if kernel32.K32GetProcessMemoryInfo(ctypes.c_void_p(h_proc), ctypes.byref(pmc), pmc.cb):
        return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
    return 0.0


def normalize_cic_label(raw_label: str) -> str:
    s = str(raw_label or "").strip()
    low = s.lower()
    if low == "benign":
        return "BENIGN"
    if "ddos" in low:
        return "DDoS"
    if low.startswith("dos") or "heartbleed" in low:
        return "DoS"
    if "portscan" in low:
        return "PortScan"
    if "patator" in low or "brute" in low and "web" not in low:
        return "Brute Force"
    if "web attack" in low or "xss" in low or "sql injection" in low:
        return "Web Attack"
    if "bot" in low:
        return "Bot"
    if "infilt" in low:
        return "Infiltration"
    return s or "UNKNOWN"


def _row_dedup_hash(vals: np.ndarray, label: str) -> int:
    h = hashlib.blake2b(vals.tobytes() + label.encode("utf-8"), digest_size=8)
    return int.from_bytes(h.digest(), "little")


def _extract_cic_canonical_chunk(df: pd.DataFrame) -> Tuple[pd.DataFrame, int]:
    """Maps a chunk of CIC-IDS2017 CSV columns onto the canonical 10-feature schema."""
    df.columns = [c.strip() for c in df.columns]
    # Drop identifier/IP/timestamp columns explicitly to avoid any target leakage
    drop_cols = [c for c in df.columns if c.lower() in IDENTIFIER_COLUMNS]
    if drop_cols:
        df = df.drop(columns=drop_cols)

    if "Label" not in df.columns:
        raise ValueError("Missing 'Label' column in CIC-IDS2017 chunk")

    labels = df["Label"].astype(str).map(normalize_cic_label)

    dur_us = pd.to_numeric(df["Flow Duration"], errors="coerce").astype("float64")
    dur_s = (dur_us / 1_000_000.0).clip(lower=0.0)
    orig_pkts = pd.to_numeric(df["Total Fwd Packets"], errors="coerce").astype("float64").clip(lower=0.0)
    resp_pkts = pd.to_numeric(df["Total Backward Packets"], errors="coerce").astype("float64").clip(lower=0.0)
    orig_bytes = pd.to_numeric(df["Total Length of Fwd Packets"], errors="coerce").astype("float64").clip(lower=0.0)
    resp_bytes = pd.to_numeric(df["Total Length of Bwd Packets"], errors="coerce").astype("float64").clip(lower=0.0)
    dest_port = pd.to_numeric(df["Destination Port"], errors="coerce").astype("float64").clip(lower=0.0, upper=65535.0)

    safe_dur = dur_s.where(dur_s > 1e-6, 1e-6)
    byte_rate = (orig_bytes + resp_bytes) / safe_dur
    pkt_rate = (orig_pkts + resp_pkts) / safe_dur
    fwd_mean = orig_bytes / orig_pkts.where(orig_pkts > 0, 1.0)
    bwd_mean = resp_bytes / resp_pkts.where(resp_pkts > 0, 1.0)

    out = pd.DataFrame(
        {
            "duration": dur_s,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
            "orig_pkts": orig_pkts,
            "resp_pkts": resp_pkts,
            "dest_port": dest_port,
            "byte_rate": byte_rate,
            "pkt_rate": pkt_rate,
            "fwd_pkt_len_mean": fwd_mean,
            "bwd_pkt_len_mean": bwd_mean,
        }
    )
    out = out.replace([np.inf, -np.inf], np.nan)
    bad_mask = out.isna().any(axis=1)
    bad_count = int(bad_mask.sum())
    if bad_count:
        out = out.loc[~bad_mask]
        labels = labels.loc[~bad_mask]

    out = out.astype(np.float32)
    out["label"] = labels.values
    return out, bad_count


def prepare_cic2017_streaming(
    raw_dir: str = DEFAULT_CIC_RAW_DIR,
    clean_dir: str = DEFAULT_CLEAN_DIR,
    chunksize: int = 50000,
    max_monday_benign: int = 180000,
    max_tue_fri_benign: int = 180000,
    max_per_attack_class: int = 45000,
) -> Dict:
    os.makedirs(clean_dir, exist_ok=True)
    avail_gb, total_gb = get_system_ram_gb()
    if avail_gb > 0 and avail_gb < 1.2:
        chunksize = min(chunksize, 20000)

    csv_files = sorted(f for f in os.listdir(raw_dir) if f.lower().endswith(".csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    t0 = time.perf_counter()
    seen_hashes = set()
    monday_frames: List[pd.DataFrame] = []
    monday_count = 0

    tue_fri_buckets: Dict[str, List[pd.DataFrame]] = {}
    tue_fri_counts: Counter = Counter()

    per_file_stats = []
    total_raw_bytes = 0
    total_raw_rows = 0
    total_bad_rows = 0
    total_duplicates = 0
    raw_class_dist: Counter = Counter()

    for fname in csv_files:
        fpath = os.path.join(raw_dir, fname)
        fsize = os.path.getsize(fpath)
        total_raw_bytes += fsize
        f_rows = 0
        f_bad = 0
        f_dups = 0
        f_kept = 0
        is_monday = fname.lower().startswith("monday")

        enc = "utf-8"
        try:
            pd.read_csv(fpath, nrows=5, encoding="utf-8")
        except UnicodeDecodeError:
            enc = "latin1"

        for chunk in pd.read_csv(fpath, chunksize=chunksize, low_memory=False, encoding=enc):
            f_rows += len(chunk)
            clean_chunk, bad_n = _extract_cic_canonical_chunk(chunk)
            f_bad += bad_n
            for lbl, cnt in clean_chunk["label"].value_counts().items():
                raw_class_dist[str(lbl)] += int(cnt)

            # In-chunk fast deduplication across all seen rows
            feats = clean_chunk[CANONICAL_FEATURES].to_numpy(dtype=np.float32)
            lbls = clean_chunk["label"].tolist()
            keep_idx = []
            for i in range(len(clean_chunk)):
                h = _row_dedup_hash(feats[i], lbls[i])
                if h in seen_hashes:
                    f_dups += 1
                    continue
                seen_hashes.add(h)
                keep_idx.append(i)

            if not keep_idx:
                continue
            dedup_df = clean_chunk.iloc[keep_idx]
            f_kept += len(dedup_df)

            if is_monday:
                ben = dedup_df[dedup_df["label"] == "BENIGN"]
                if monday_count < max_monday_benign and len(ben) > 0:
                    need = max_monday_benign - monday_count
                    take = ben.iloc[:need]
                    monday_frames.append(take)
                    monday_count += len(take)
            else:
                for cls_name, grp in dedup_df.groupby("label"):
                    cap = max_tue_fri_benign if cls_name == "BENIGN" else max_per_attack_class
                    cur = tue_fri_counts[cls_name]
                    if cur < cap:
                        take = grp.iloc[: (cap - cur)]
                        tue_fri_buckets.setdefault(str(cls_name), []).append(take)
                        tue_fri_counts[cls_name] += len(take)

        total_raw_rows += f_rows
        total_bad_rows += f_bad
        total_duplicates += f_dups
        per_file_stats.append(
            {
                "filename": fname,
                "size_mb": round(fsize / (1024 * 1024), 2),
                "raw_rows": f_rows,
                "nan_or_inf_dropped": f_bad,
                "duplicates_removed": f_dups,
                "unique_valid_rows": f_kept,
            }
        )
        print(f"[PREP] {fname}: raw={f_rows:,}, bad={f_bad:,}, dups={f_dups:,}, unique={f_kept:,}")
        gc.collect()

    monday_df = pd.concat(monday_frames, ignore_index=True) if monday_frames else pd.DataFrame(columns=CANONICAL_FEATURES + ["label"])
    tue_fri_list = [pd.concat(frames, ignore_index=True) for frames in tue_fri_buckets.values()]
    tue_fri_df = pd.concat(tue_fri_list, ignore_index=True) if tue_fri_list else pd.DataFrame(columns=CANONICAL_FEATURES + ["label"])

    monday_path = os.path.join(clean_dir, "cic2017_benign_monday.csv.gz")
    tue_fri_path = os.path.join(clean_dir, "cic2017_multiclass_tue_fri.csv.gz")
    monday_df.to_csv(monday_path, index=False, compression="gzip")
    tue_fri_df.to_csv(tue_fri_path, index=False, compression="gzip")

    summary = {
        "dataset": "CIC-IDS2017",
        "source": "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017 (UNB CIC-IDS2017 CSV Mirror)",
        "canonical_features": CANONICAL_FEATURES,
        "raw_total_bytes": total_raw_bytes,
        "raw_total_mb": round(total_raw_bytes / (1024 * 1024), 2),
        "raw_total_rows": total_raw_rows,
        "nan_inf_rows_dropped": total_bad_rows,
        "duplicate_rows_removed": total_duplicates,
        "raw_class_distribution": dict(raw_class_dist),
        "cleaned_monday_benign_rows": len(monday_df),
        "cleaned_tue_fri_rows": len(tue_fri_df),
        "cleaned_tue_fri_class_distribution": {k: int(v) for k, v in tue_fri_df["label"].value_counts().items()},
        "cleaned_monday_size_mb": round(os.path.getsize(monday_path) / (1024 * 1024), 2),
        "cleaned_tue_fri_size_mb": round(os.path.getsize(tue_fri_path) / (1024 * 1024), 2),
        "per_file_stats": per_file_stats,
        "system_ram_gb": {"available": avail_gb, "total": total_gb},
        "peak_ram_mb": get_peak_ram_mb(),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }
    summary_path = os.path.join(clean_dir, "cic_ids2017_summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[DONE] Summary written -> {summary_path} (Peak RAM: {summary['peak_ram_mb']} MB)")
    return summary


def prepare_unsw_nb15(input_csv: str, output_csv: str) -> None:
    """Backward-compatible helper for UNSW-NB15 mapping onto the Canonical 10-feature schema."""
    df = pd.read_csv(input_csv, low_memory=False)
    df.columns = [c.strip().lower() for c in df.columns]
    dur = pd.to_numeric(df.get("dur", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    sbytes = pd.to_numeric(df.get("sbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dbytes = pd.to_numeric(df.get("dbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    spkts = pd.to_numeric(df.get("spkts", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dpkts = pd.to_numeric(df.get("dpkts", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dsport = pd.to_numeric(df.get("dsport", 0), errors="coerce").fillna(0.0).clip(lower=0.0, upper=65535.0)
    safe_dur = dur.where(dur > 1e-6, 1e-6)
    lbl = df["attack_cat"].fillna("BENIGN").astype(str).str.strip() if "attack_cat" in df.columns else df.get("label", 0)
    out = pd.DataFrame(
        {
            "duration": dur.astype(np.float32),
            "orig_bytes": sbytes.astype(np.float32),
            "resp_bytes": dbytes.astype(np.float32),
            "orig_pkts": spkts.astype(np.float32),
            "resp_pkts": dpkts.astype(np.float32),
            "dest_port": dsport.astype(np.float32),
            "byte_rate": ((sbytes + dbytes) / safe_dur).astype(np.float32),
            "pkt_rate": ((spkts + dpkts) / safe_dur).astype(np.float32),
            "fwd_pkt_len_mean": (sbytes / spkts.where(spkts > 0, 1.0)).astype(np.float32),
            "bwd_pkt_len_mean": (dbytes / dpkts.where(dpkts > 0, 1.0)).astype(np.float32),
            "label": lbl,
        }
    )
    os.makedirs(os.path.dirname(output_csv), exist_ok=True)
    out.to_csv(output_csv, index=False)
    print(f"Saved prepared UNSW-NB15 dataset ({len(out)} rows) to {output_csv}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prepare CIC-IDS2017 or UNSW-NB15 flows safely within 8 GB RAM")
    parser.add_argument("--dataset", choices=["cic2017", "unsw"], default="cic2017")
    parser.add_argument("--raw-dir", default=DEFAULT_CIC_RAW_DIR)
    parser.add_argument("--clean-dir", default=DEFAULT_CLEAN_DIR)
    parser.add_argument("--chunksize", type=int, default=50000)
    parser.add_argument("--input", help="UNSW-NB15 CSV path if --dataset unsw")
    parser.add_argument("--output", default=os.path.join(DEFAULT_CLEAN_DIR, "unsw_prepared.csv"))
    args = parser.parse_args()
    if args.dataset == "unsw":
        if not args.input:
            raise SystemExit("--input required for --dataset unsw")
        prepare_unsw_nb15(args.input, args.output)
    else:
        prepare_cic2017_streaming(raw_dir=args.raw_dir, clean_dir=args.clean_dir, chunksize=args.chunksize)
