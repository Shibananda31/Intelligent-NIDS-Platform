import os
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.core.config import settings, BASE_DIR
from app.models.nids import NetworkEvent, Collector, Sensor, SystemSetting, AuditLog
from app.collectors.file_collector import FileCollectorService
from app.correlation.correlator import CorrelationEngine
from app.ml.inference import MLInferenceService


def _get_setting_int(db: Session, key: str, default: int) -> int:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    try:
        return int(row.value) if row else default
    except Exception:
        return default


def _get_setting_bool(db: Session, key: str, default: bool) -> bool:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if not row:
        return default
    return row.value.lower() in ("true", "1", "yes")


class IngestionService:
    """Persists parsed records with deduplication, triggers correlation, and runs ML inference."""

    @staticmethod
    def ingest_parsed_records(
        db: Session,
        records: List[Dict[str, Any]],
        sensor_id: str | None = None,
        is_demo: bool = False,
    ) -> Dict[str, int]:
        window = _get_setting_int(db, "correlation_window_seconds", settings.CORRELATION_WINDOW_SECONDS)
        ml_enabled = _get_setting_bool(db, "ml_enabled", settings.ENABLE_ML_DETECTION)

        inserted = 0
        duplicates = 0
        alerts_created = 0
        ml_alerts_created = 0

        def _clip(val: object, max_len: int) -> str | None:
            if val is None:
                return None
            s = str(val)
            if len(s) <= max_len:
                return s
            return s[: max_len - 3] + "..." if max_len > 3 else s[:max_len]

        for rec in records:
            existing = db.query(NetworkEvent.id).filter(NetworkEvent.event_hash == rec["event_hash"]).first()
            if existing:
                duplicates += 1
                continue

            ev = NetworkEvent(
                sensor_id=sensor_id,
                source_engine=_clip(rec["source_engine"], 20) or "unknown",
                event_type=_clip(rec["event_type"], 30) or "unknown",
                event_timestamp=rec["event_timestamp"],
                src_ip=_clip(rec.get("src_ip"), 45),
                src_port=rec.get("src_port"),
                dest_ip=_clip(rec.get("dest_ip"), 45),
                dest_port=rec.get("dest_port"),
                protocol=_clip(rec.get("protocol"), 15),
                app_protocol=_clip(rec.get("app_protocol"), 30),
                severity=rec.get("severity", 5),
                signature=_clip(rec.get("signature"), 255),
                category=_clip(rec.get("category"), 120),
                community_id=_clip(rec.get("community_id"), 100),
                event_hash=rec["event_hash"][:64],
                is_demo=is_demo,
                raw_event=rec.get("raw_event"),
            )
            db.add(ev)
            db.flush()
            inserted += 1

            alert = CorrelationEngine.process_event_for_alerts(db, ev, window_seconds=window)
            if alert:
                alerts_created += 1

            ml_alert = MLInferenceService.evaluate_event(db, ev, ml_enabled=ml_enabled)
            if ml_alert:
                ml_alerts_created += 1

        db.commit()
        return {
            "events_inserted": inserted,
            "duplicates_skipped": duplicates,
            "alerts_created": alerts_created,
            "ml_alerts_created": ml_alerts_created,
        }

    @classmethod
    def poll_all_collectors(cls, db: Session, is_demo: bool = False) -> Dict[str, Any]:
        collectors = db.query(Collector).all()
        totals = {"collectors_polled": 0, "events_inserted": 0, "duplicates_skipped": 0, "alerts_created": 0, "ml_alerts_created": 0, "parse_errors": 0}
        for col in collectors:
            records, errs = FileCollectorService.read_incremental(db, col)
            res = cls.ingest_parsed_records(db, records, sensor_id=col.sensor_id, is_demo=is_demo)
            col.events_ingested = (col.events_ingested or 0) + res["events_inserted"]
            db.commit()
            totals["collectors_polled"] += 1
            totals["events_inserted"] += res["events_inserted"]
            totals["duplicates_skipped"] += res["duplicates_skipped"]
            totals["alerts_created"] += res["alerts_created"]
            totals["ml_alerts_created"] += res["ml_alerts_created"]
            totals["parse_errors"] += errs
        return totals

    @classmethod
    def ingest_demo_sample_data(cls, db: Session, username: str = "system") -> Dict[str, Any]:
        sensor = db.query(Sensor).first()
        sensor_id = sensor.id if sensor else None

        total = {"events_inserted": 0, "duplicates_skipped": 0, "alerts_created": 0, "ml_alerts_created": 0, "errors": []}

        eve_path = os.path.join(str(BASE_DIR), "data", "sample", "eve.json")
        if os.path.exists(eve_path):
            with open(eve_path, "r", encoding="utf-8", errors="replace") as f:
                recs, errs = FileCollectorService.parse_raw_content(f.read(), "suricata")
            res = cls.ingest_parsed_records(db, recs, sensor_id=sensor_id, is_demo=True)
            for k in ("events_inserted", "duplicates_skipped", "alerts_created", "ml_alerts_created"):
                total[k] += res[k]
            total["errors"].extend(errs)

        zeek_dir = os.path.join(str(BASE_DIR), "data", "sample", "zeek")
        for log_type in ("conn", "dns", "http", "ssl", "notice", "weird"):
            zpath = os.path.join(zeek_dir, f"{log_type}.log")
            if os.path.exists(zpath):
                with open(zpath, "r", encoding="utf-8", errors="replace") as f:
                    recs, errs = FileCollectorService.parse_raw_content(f.read(), "zeek", log_type=log_type)
                res = cls.ingest_parsed_records(db, recs, sensor_id=sensor_id, is_demo=True)
                for k in ("events_inserted", "duplicates_skipped", "alerts_created", "ml_alerts_created"):
                    total[k] += res[k]
                total["errors"].extend(errs)

        db.add(
            AuditLog(
                username=username,
                action="demo_sample_ingested",
                target_resource="data/sample",
                details=total,
            )
        )
        db.commit()
        return total
