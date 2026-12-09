import os
import re
import subprocess
import uuid
from datetime import datetime
from typing import Dict, Any
from sqlalchemy.orm import Session

from app.core.config import BASE_DIR
from app.models.nids import Sensor, AuditLog
from app.collectors.file_collector import FileCollectorService
from app.services.ingestion_service import IngestionService
from app.services.feeds_service import COMBINED_RULES, CUSTOM_RULES

PCAP_UPLOAD_DIR = os.path.join(str(BASE_DIR), "data", "imports", "pcaps")
PCAP_RUNS_DIR = os.path.join(str(BASE_DIR), "data", "imports", "pcap_runs")


def _win_to_wsl_path(win_path: str) -> str:
    norm = os.path.abspath(win_path).replace("\\", "/")
    if len(norm) >= 2 and norm[1] == ":":
        drive = norm[0].lower()
        return f"/mnt/{drive}{norm[2:]}"
    return norm


def _is_ubuntu_nids_available() -> bool:
    try:
        out = subprocess.check_output(["wsl", "--list", "--quiet"], timeout=5)
        txt = out.decode("utf-16le", errors="ignore").replace("\x00", "")
        return "Ubuntu-NIDS" in txt
    except Exception:
        return False


class PcapReplayService:
    """Safely replays authorized .pcap/.pcapng captures through Suricata 7.0.3 and Zeek 9.0.2 inside Ubuntu-NIDS."""

    @classmethod
    def replay_pcap_bytes(cls, db: Session, filename: str, content: bytes, username: str = "system") -> Dict[str, Any]:
        os.makedirs(PCAP_UPLOAD_DIR, exist_ok=True)
        os.makedirs(PCAP_RUNS_DIR, exist_ok=True)

        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(filename or "capture.pcap"))
        run_id = f"{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        pcap_path = os.path.join(PCAP_UPLOAD_DIR, f"{run_id}_{safe_name}")
        run_dir = os.path.join(PCAP_RUNS_DIR, run_id)
        suri_out = os.path.join(run_dir, "suricata")
        zeek_out = os.path.join(run_dir, "zeek")
        os.makedirs(suri_out, exist_ok=True)
        os.makedirs(zeek_out, exist_ok=True)

        with open(pcap_path, "wb") as f:
            f.write(content)

        if not _is_ubuntu_nids_available():
            raise RuntimeError("Ubuntu-NIDS WSL2 environment is not available for offline PCAP replay.")

        rules_win = COMBINED_RULES if os.path.exists(COMBINED_RULES) else CUSTOM_RULES
        zeek_policy_win = os.path.join(str(BASE_DIR), "integrations", "zeek", "scripts", "local.zeek")

        wsl_pcap = _win_to_wsl_path(pcap_path)
        wsl_suri_out = _win_to_wsl_path(suri_out)
        wsl_zeek_out = _win_to_wsl_path(zeek_out)
        wsl_rules = _win_to_wsl_path(rules_win)
        wsl_zeek_policy = _win_to_wsl_path(zeek_policy_win)

        cmd = (
            f"suricata -r '{wsl_pcap}' -S '{wsl_rules}' -k none -l '{wsl_suri_out}' "
            f"--set outputs.1.eve-log.community-id=true >/dev/null 2>&1 || true; "
            f"cd '{wsl_zeek_out}' && zeek -Cr '{wsl_pcap}' '{wsl_zeek_policy}'"
        )
        proc = subprocess.run(
            ["wsl", "-d", "Ubuntu-NIDS", "--", "bash", "-lc", cmd],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"PCAP replay failed: {proc.stderr or proc.stdout}")

        sensor = db.query(Sensor).first()
        sensor_id = sensor.id if sensor else None

        summary = {
            "run_id": run_id,
            "filename": safe_name,
            "suricata_events": 0,
            "zeek_events": 0,
            "events_inserted": 0,
            "duplicates_skipped": 0,
            "alerts_created": 0,
            "ml_alerts_created": 0,
            "parse_errors": 0,
        }

        eve_file = os.path.join(suri_out, "eve.json")
        if os.path.exists(eve_file):
            with open(eve_file, "r", encoding="utf-8", errors="replace") as f:
                recs, errs = FileCollectorService.parse_raw_content(f.read(), engine="suricata")
            summary["suricata_events"] = len(recs)
            summary["parse_errors"] += len(errs)
            res = IngestionService.ingest_parsed_records(db, recs, sensor_id=sensor_id, is_demo=False)
            for k in ("events_inserted", "duplicates_skipped", "alerts_created", "ml_alerts_created"):
                summary[k] += res[k]

        for log_type in ("conn", "dns", "http", "ssl", "notice", "weird"):
            zfile = os.path.join(zeek_out, f"{log_type}.log")
            if os.path.exists(zfile):
                with open(zfile, "r", encoding="utf-8", errors="replace") as f:
                    recs, errs = FileCollectorService.parse_raw_content(f.read(), engine="zeek", log_type=log_type)
                summary["zeek_events"] += len(recs)
                summary["parse_errors"] += len(errs)
                res = IngestionService.ingest_parsed_records(db, recs, sensor_id=sensor_id, is_demo=False)
                for k in ("events_inserted", "duplicates_skipped", "alerts_created", "ml_alerts_created"):
                    summary[k] += res[k]

        db.add(AuditLog(username=username, action="pcap_replayed", target_resource=safe_name, details=summary))
        db.commit()
        return summary
