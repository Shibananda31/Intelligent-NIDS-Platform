import uuid
from datetime import datetime
from sqlalchemy import (
    Column,
    String,
    Integer,
    BigInteger,
    Float,
    Boolean,
    DateTime,
    Text,
    JSON,
    ForeignKey,
    Table,
    Index,
)
from sqlalchemy.orm import relationship
from app.core.database import Base

alert_events = Table(
    "alert_events",
    Base.metadata,
    Column("alert_id", String(36), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", String(36), ForeignKey("network_events.id", ondelete="CASCADE"), primary_key=True),
)


class Role(Base):
    __tablename__ = "roles"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(30), unique=True, nullable=False, index=True)
    description = Column(String(255))
    permissions = Column(JSON, default=list)


class User(Base):
    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(100), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(String(36), ForeignKey("roles.id"), nullable=True)
    role = Column(String(20), default="analyst", nullable=False)  # admin, analyst, viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    role_obj = relationship("Role")


class Sensor(Base):
    __tablename__ = "sensors"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(100), unique=True, nullable=False)
    hostname = Column(String(100))
    ip_address = Column(String(50))
    sensor_type = Column(String(50), default="dual")  # suricata, zeek, dual
    status = Column(String(20), default="online")  # online, offline, degraded
    environment = Column(String(50), default="windows-native")
    last_seen = Column(DateTime, default=datetime.utcnow)

    collectors = relationship("Collector", back_populates="sensor", cascade="all, delete-orphan")


class Collector(Base):
    __tablename__ = "collectors"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sensor_id = Column(String(36), ForeignKey("sensors.id"), nullable=True)
    name = Column(String(100), unique=True, nullable=False)
    engine = Column(String(20), nullable=False)  # suricata, zeek
    log_format = Column(String(20), default="eve_json")  # eve_json, zeek_json, zeek_tsv
    source_path = Column(String(500), nullable=False)
    last_offset = Column(BigInteger, default=0)
    last_inode = Column(String(128), default="")
    events_ingested = Column(Integer, default=0)
    parse_errors = Column(Integer, default=0)
    status = Column(String(20), default="idle")  # healthy, idle, error, disabled
    last_error = Column(Text, nullable=True)
    last_run_at = Column(DateTime, nullable=True)

    sensor = relationship("Sensor", back_populates="collectors")


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sensor_id = Column(String(36), ForeignKey("sensors.id"), nullable=True)
    source_engine = Column(String(20), nullable=False, index=True)  # suricata, zeek
    event_type = Column(String(30), nullable=False, index=True)  # alert, conn, dns, http, ssl, notice, weird, flow
    event_timestamp = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), index=True)
    src_port = Column(Integer)
    dest_ip = Column(String(45), index=True)
    dest_port = Column(Integer)
    protocol = Column(String(15))
    app_protocol = Column(String(30))
    severity = Column(Integer, default=5, index=True)  # 1=Critical, 2=High, 3=Medium, 4=Low, 5=Info
    signature = Column(String(255))
    category = Column(String(120))
    community_id = Column(String(100), index=True)
    event_hash = Column(String(64), unique=True, nullable=False, index=True)
    is_demo = Column(Boolean, default=False)
    raw_event = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)

    __table_args__ = (
        Index("idx_network_events_engine_type", "source_engine", "event_type"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(255), nullable=False)
    description = Column(Text)
    source_engine = Column(String(20), nullable=False, index=True)  # suricata, zeek, ml, correlated
    severity = Column(Integer, nullable=False, index=True)  # 1..5
    status = Column(String(20), default="new", index=True)  # new, investigating, resolved, false_positive
    src_ip = Column(String(45), index=True)
    src_port = Column(Integer)
    dest_ip = Column(String(45), index=True)
    dest_port = Column(Integer)
    protocol = Column(String(15))
    signature = Column(String(255))
    category = Column(String(120))
    community_id = Column(String(100), index=True)
    confidence_score = Column(Float, default=1.0)
    model_version_id = Column(String(36), ForeignKey("ml_model_versions.id"), nullable=True)
    alert_metadata = Column(JSON)
    is_suppressed = Column(Boolean, default=False, index=True)
    is_demo = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    events = relationship("NetworkEvent", secondary=alert_events, backref="associated_alerts")
    history = relationship("AlertStatusHistory", backref="alert", cascade="all, delete-orphan")
    notes = relationship("AnalystNote", backref="alert", cascade="all, delete-orphan")


class AlertStatusHistory(Base):
    __tablename__ = "alert_status_history"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id = Column(String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True)
    username = Column(String(50), default="system")
    old_status = Column(String(20))
    new_status = Column(String(20), nullable=False)
    comment = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)


class AnalystNote(Base):
    __tablename__ = "analyst_notes"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id = Column(String(36), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True)
    user_name = Column(String(50), default="Analyst")
    note = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class DetectionRuleMetadata(Base):
    __tablename__ = "detection_rules_metadata"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    rule_sid = Column(String(50), unique=True, nullable=False)
    engine = Column(String(20), nullable=False)  # suricata, zeek, ml
    name = Column(String(255), nullable=False)
    category = Column(String(120))
    severity = Column(Integer, default=3)
    enabled = Column(Boolean, default=True)
    description = Column(Text)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AllowlistRule(Base):
    __tablename__ = "allowlist_rules"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    match_type = Column(String(30), nullable=False)  # ip, signature, community_id
    match_value = Column(String(255), nullable=False)
    reason = Column(Text, nullable=False)
    created_by = Column(String(50), default="admin")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class MLModelVersion(Base):
    __tablename__ = "ml_model_versions"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    model_name = Column(String(100), nullable=False)
    version = Column(String(30), nullable=False)
    algorithm = Column(String(50), nullable=False)
    dataset_name = Column(String(100), default="UNSW-NB15-Schema")
    f1_score = Column(Float)
    precision = Column(Float)
    recall = Column(Float)
    false_positive_rate = Column(Float)
    metrics = Column(JSON)
    is_active = Column(Boolean, default=True)
    trained_at = Column(DateTime, default=datetime.utcnow)


class Report(Base):
    __tablename__ = "reports"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(255), nullable=False)
    report_type = Column(String(50), nullable=False)
    format = Column(String(10), default="json")  # json, csv, pdf
    filters = Column(JSON)
    content = Column(JSON)
    generated_by = Column(String(50), default="system")
    generated_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True)
    username = Column(String(50), default="system")
    action = Column(String(100), nullable=False)
    target_resource = Column(String(120))
    details = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(80), primary_key=True)
    value = Column(String(500), nullable=False)
    description = Column(String(255))
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
