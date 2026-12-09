import json
import os
from datetime import datetime
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.models.nids import (
    Role,
    User,
    Sensor,
    Collector,
    DetectionRuleMetadata,
    SystemSetting,
    MLModelVersion,
)


def seed_initial_data(db: Session) -> None:
    """Seeds default RBAC roles, initial users, sensor/collectors, settings, and rule metadata."""
    default_roles = [
        ("admin", "Full system administration, user management, settings, and triage", ["read", "triage", "ingest", "admin"]),
        ("analyst", "Alert investigation, status triage, notes, ingestion, and reporting", ["read", "triage", "ingest"]),
        ("viewer", "Read-only monitoring access to dashboards, events, and reports", ["read"]),
    ]
    role_map = {}
    for rname, desc, perms in default_roles:
        role = db.query(Role).filter(Role.name == rname).first()
        if not role:
            role = Role(name=rname, description=desc, permissions=perms)
            db.add(role)
            db.flush()
        role_map[rname] = role

    default_users = [
        ("admin", "admin@nids.local", "Admin@1234", "admin"),
        ("analyst", "analyst@nids.local", "Analyst@1234", "analyst"),
        ("viewer", "viewer@nids.local", "Viewer@1234", "viewer"),
    ]
    for uname, email, pwd, rname in default_users:
        if not db.query(User).filter(User.username == uname).first():
            db.add(
                User(
                    username=uname,
                    email=email,
                    password_hash=hash_password(pwd),
                    role_id=role_map[rname].id,
                    role=rname,
                    is_active=True,
                )
            )

    sensor = db.query(Sensor).filter(Sensor.name == "local-win11-sensor").first()
    if not sensor:
        sensor = Sensor(
            name="local-win11-sensor",
            hostname="windows-host-d-drive",
            ip_address="127.0.0.1",
            sensor_type="dual",
            status="online",
            environment="windows-native",
            last_seen=datetime.utcnow(),
        )
        db.add(sensor)
        db.flush()

    collectors_cfg = [
        ("suricata-eve-collector", "suricata", "eve_json", settings.SURICATA_EVE_PATH),
    ]
    for log_name in [x.strip() for x in settings.ZEEK_ENABLED_LOGS.split(",") if x.strip()]:
        collectors_cfg.append(
            (f"zeek-{log_name}-collector", "zeek", "zeek_json", os.path.join(settings.ZEEK_LOG_DIR, f"{log_name}.log"))
        )

    for cname, engine, fmt, spath in collectors_cfg:
        existing_col = db.query(Collector).filter(Collector.name == cname).first()
        if not existing_col:
            db.add(
                Collector(
                    sensor_id=sensor.id,
                    name=cname,
                    engine=engine,
                    log_format=fmt,
                    source_path=spath,
                    status="idle",
                )
            )
        elif existing_col.source_path != spath:
            existing_col.source_path = spath
            existing_col.last_offset = 0
            existing_col.last_inode = ""

    default_settings = [
        ("demo_mode", "true" if settings.DEMO_MODE else "false", "Whether demo sample ingestion is enabled and flagged in UI"),
        ("ml_enabled", "true" if settings.ENABLE_ML_DETECTION else "false", "Enable Scikit-learn Isolation Forest anomaly detection layer"),
        ("correlation_window_seconds", str(settings.CORRELATION_WINDOW_SECONDS), "Time window in seconds for cross-engine event correlation"),
        ("retention_days", str(settings.RETENTION_DAYS), "Raw event payload retention days"),
        ("suricata_eve_path", settings.SURICATA_EVE_PATH, "Configured Suricata EVE JSON log path"),
        ("zeek_log_dir", settings.ZEEK_LOG_DIR, "Configured Zeek log directory"),
    ]
    for k, v, desc in default_settings:
        row = db.query(SystemSetting).filter(SystemSetting.key == k).first()
        if not row:
            db.add(SystemSetting(key=k, value=v, description=desc))
        elif k in ("demo_mode", "suricata_eve_path", "zeek_log_dir"):
            row.value = v

    sample_rules = [
        ("2018358", "suricata", "ET HUNTING Suspicious HTTP Admin URI Probe", "Web Application Attack", 1),
        ("1000003", "suricata", "NIDS PLATFORM TEST - SSH Brute Force Pattern", "Attempted Administrator Privilege Gain", 1),
        ("2027865", "suricata", "ET DNS Query to High-Entropy Tunneling Subdomain", "Potential Corporate Privacy Violation", 2),
        ("2030112", "suricata", "ET JA3 Hash Match Self-Signed Scanner TLS Client", "Misc Attack", 2),
        ("1000002", "suricata", "NIDS PLATFORM TEST - Excessive ICMP Echo Sweep", "Attempted Information Leak", 3),
        ("ZEEK-SSH-GUESS", "zeek", "SSH::Password_Guessing", "Zeek Notice", 2),
        ("ML-IF-001", "ml", "ML Isolation Forest Flow Anomaly", "ML Behavioral Anomaly", 3),
    ]
    for sid, eng, name, cat, sev in sample_rules:
        if not db.query(DetectionRuleMetadata).filter(DetectionRuleMetadata.rule_sid == sid).first():
            db.add(
                DetectionRuleMetadata(
                    rule_sid=sid,
                    engine=eng,
                    name=name,
                    category=cat,
                    severity=sev,
                    enabled=True,
                )
            )

    # Sync ML model version metadata if present on disk
    meta_path = os.path.join(settings.ML_MODEL_DIR, "model_metadata.json")
    if os.path.exists(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            ver = str(meta.get("version", "1.0.0"))[:30]
            if not db.query(MLModelVersion).filter(MLModelVersion.version == ver).first():
                db.query(MLModelVersion).filter(MLModelVersion.is_active == True).update({"is_active": False})
                metrics = meta.get("metrics", {})
                db.add(
                    MLModelVersion(
                        model_name=str(meta.get("model_name", "NIDS Isolation Forest Baseline"))[:100],
                        version=ver,
                        algorithm=str(meta.get("algorithm", "IsolationForest"))[:50],
                        dataset_name=str(meta.get("dataset_name", "UNSW-NB15-Derived Flow Features"))[:100],
                        f1_score=metrics.get("f1_score"),
                        precision=metrics.get("precision"),
                        recall=metrics.get("recall"),
                        false_positive_rate=metrics.get("false_positive_rate"),
                        metrics=metrics,
                        is_active=True,
                    )
                )
        except Exception:
            pass

    db.commit()
