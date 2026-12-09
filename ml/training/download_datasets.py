"""
Downloads public CIC-IDS2017 CSV files into D:\\Desktop\\Intelligent-NIDS-Platform\\ml\\datasets\\raw\\cic-ids2017
without overwriting original files once downloaded, using bounded streaming buffers for 8 GB RAM laptops.
"""
import argparse
import os
import httpx

RAW_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "datasets", "raw", "cic-ids2017")
)

CIC_FILES = [
    ("Monday-WorkingHours.pcap_ISCX.csv", 176927918),
    ("Tuesday-WorkingHours.pcap_ISCX.csv", 135078995),
    ("Wednesday-workingHours.pcap_ISCX.csv", 225166395),
    ("Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv", 52023263),
    ("Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv", 83102436),
    ("Friday-WorkingHours-Morning.pcap_ISCX.csv", 58316725),
    ("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", 76906168),
    ("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", 77123859),
]

BASE_URL = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main"


def download_cic2017(target_dir: str = RAW_DIR, overwrite: bool = False) -> None:
    os.makedirs(target_dir, exist_ok=True)
    with httpx.Client(follow_redirects=True, timeout=60.0) as client:
        for fname, expected_size in CIC_FILES:
            dest = os.path.join(target_dir, fname)
            if os.path.exists(dest) and not overwrite and os.path.getsize(dest) == expected_size:
                print(f"[SKIP] Already verified: {fname} ({expected_size:,} bytes)")
                continue
            tmp = dest + ".part"
            url = f"{BASE_URL}/{fname}"
            print(f"[DOWN] {fname} ({expected_size / (1024 * 1024):.1f} MB) ...")
            written = 0
            with client.stream("GET", url) as resp:
                resp.raise_for_status()
                with open(tmp, "wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=1024 * 512):
                        f.write(chunk)
                        written += len(chunk)
            if os.path.exists(dest):
                os.remove(dest)
            os.replace(tmp, dest)
            print(f"[DONE] Saved {fname}: {written:,} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download CIC-IDS2017 CSV datasets safely to D: drive")
    parser.add_argument("--out-dir", default=RAW_DIR)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    download_cic2017(args.out_dir, overwrite=args.overwrite)
