import hashlib
import logging
import os
from datetime import datetime
from typing import List, Dict, Any, Tuple
from sqlalchemy.orm import Session

from app.models.nids import Collector
from app.parsers.engine_parsers import SuricataParser, ZeekParser, ZeekTSVHeader

logger = logging.getLogger("nids.collector")


def _file_fingerprint(path: str) -> str:
    """Computes a rotation fingerprint using inode/dev (when available) + first line hash."""
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            head = f.read(256)
        head_hash = hashlib.sha1(head).hexdigest()[:12]
        return f"{st.st_ino}:{head_hash}"
    except Exception:
        return ""


class FileCollectorService:
    """Safely tails Suricata EVE JSON and Zeek logs with rotation detection and error logging."""

    @staticmethod
    def read_incremental(
        db: Session,
        collector: Collector,
        max_lines: int = 5000,
    ) -> Tuple[List[Dict[str, Any]], int]:
        path = collector.source_path
        if collector.status == "disabled":
            return [], 0

        if not os.path.exists(path):
            collector.status = "idle"
            collector.last_error = f"Waiting for log file: {path}"
            collector.last_run_at = datetime.utcnow()
            db.commit()
            return [], 0

        try:
            file_size = os.path.getsize(path)
            fingerprint = _file_fingerprint(path)
            offset = collector.last_offset or 0

            # Detect log rotation or truncation
            if file_size < offset or (collector.last_inode and fingerprint and collector.last_inode != fingerprint):
                logger.info("Log rotation or truncation detected for %s; resetting offset", path)
                offset = 0

            parsed_records: List[Dict[str, Any]] = []
            errors_in_run = 0
            last_err_msg = None
            tsv_header = ZeekTSVHeader() if collector.engine == "zeek" else None

            # If Zeek TSV is tailed mid-file, inspect header lines from file start
            if collector.engine == "zeek" and offset > 0:
                with open(path, "r", encoding="utf-8", errors="replace") as hf:
                    for hline in hf:
                        if hline.startswith("#"):
                            tsv_header.process_header_line(hline)
                        else:
                            break

            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                lines_read = 0
                while lines_read < max_lines:
                    line = f.readline()
                    if not line:
                        break
                    lines_read += 1

                    if collector.engine == "suricata":
                        rec, err = SuricataParser.parse_line(line)
                    else:
                        log_type = os.path.basename(path).split(".")[0] or "conn"
                        rec, err = ZeekParser.parse_line(line, log_type=log_type, tsv_header=tsv_header)

                    if err:
                        errors_in_run += 1
                        last_err_msg = err
                        logger.warning("Parser error (%s): %s", collector.name, err)
                    elif rec is not None:
                        parsed_records.append(rec)

                new_offset = f.tell()

            collector.last_offset = new_offset
            collector.last_inode = fingerprint
            collector.parse_errors = (collector.parse_errors or 0) + errors_in_run
            collector.last_error = last_err_msg
            collector.status = "healthy" if errors_in_run == 0 else "error"
            collector.last_run_at = datetime.utcnow()
            db.commit()
            return parsed_records, errors_in_run
        except Exception as exc:
            logger.exception("Collector failed for %s", path)
            collector.status = "error"
            collector.last_error = str(exc)
            collector.last_run_at = datetime.utcnow()
            db.commit()
            return [], 1

    @staticmethod
    def parse_raw_content(content: str, engine: str, log_type: str = "conn") -> Tuple[List[Dict[str, Any]], List[str]]:
        """Parses uploaded or demo log content without modifying file-tail offsets."""
        records: List[Dict[str, Any]] = []
        errors: List[str] = []
        tsv_header = ZeekTSVHeader() if engine == "zeek" else None

        for idx, line in enumerate(content.splitlines(), start=1):
            if engine == "suricata":
                rec, err = SuricataParser.parse_line(line)
            else:
                rec, err = ZeekParser.parse_line(line, log_type=log_type, tsv_header=tsv_header)

            if err:
                errors.append(f"Line {idx}: {err}")
            elif rec is not None:
                records.append(rec)

        return records, errors
