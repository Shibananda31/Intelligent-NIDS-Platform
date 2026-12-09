"""Initial NIDS platform schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-07
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "roles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(30), nullable=False, unique=True),
        sa.Column("description", sa.String(255)),
        sa.Column("permissions", sa.JSON()),
    )
    op.create_index("ix_roles_name", "roles", ["name"])

    op.create_table(
        "users",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("username", sa.String(50), nullable=False, unique=True),
        sa.Column("email", sa.String(100), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role_id", sa.String(36), sa.ForeignKey("roles.id"), nullable=True),
        sa.Column("role", sa.String(20), nullable=False),
        sa.Column("is_active", sa.Boolean(), default=True),
        sa.Column("created_at", sa.DateTime()),
    )
    op.create_index("ix_users_username", "users", ["username"])

    op.create_table(
        "sensors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("hostname", sa.String(100)),
        sa.Column("ip_address", sa.String(50)),
        sa.Column("sensor_type", sa.String(50)),
        sa.Column("status", sa.String(20)),
        sa.Column("environment", sa.String(50)),
        sa.Column("last_seen", sa.DateTime()),
    )

    op.create_table(
        "collectors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("sensor_id", sa.String(36), sa.ForeignKey("sensors.id"), nullable=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("engine", sa.String(20), nullable=False),
        sa.Column("log_format", sa.String(20)),
        sa.Column("source_path", sa.String(500), nullable=False),
        sa.Column("last_offset", sa.BigInteger(), default=0),
        sa.Column("last_inode", sa.String(128)),
        sa.Column("events_ingested", sa.Integer(), default=0),
        sa.Column("parse_errors", sa.Integer(), default=0),
        sa.Column("status", sa.String(20)),
        sa.Column("last_error", sa.Text()),
        sa.Column("last_run_at", sa.DateTime()),
    )

    op.create_table(
        "network_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("sensor_id", sa.String(36), sa.ForeignKey("sensors.id"), nullable=True),
        sa.Column("source_engine", sa.String(20), nullable=False),
        sa.Column("event_type", sa.String(30), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(), nullable=False),
        sa.Column("src_ip", sa.String(45)),
        sa.Column("src_port", sa.Integer()),
        sa.Column("dest_ip", sa.String(45)),
        sa.Column("dest_port", sa.Integer()),
        sa.Column("protocol", sa.String(15)),
        sa.Column("app_protocol", sa.String(30)),
        sa.Column("severity", sa.Integer(), default=5),
        sa.Column("signature", sa.String(255)),
        sa.Column("category", sa.String(120)),
        sa.Column("community_id", sa.String(100)),
        sa.Column("event_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("is_demo", sa.Boolean(), default=False),
        sa.Column("raw_event", sa.JSON()),
        sa.Column("created_at", sa.DateTime()),
    )
    op.create_index("ix_network_events_source_engine", "network_events", ["source_engine"])
    op.create_index("ix_network_events_event_type", "network_events", ["event_type"])
    op.create_index("ix_network_events_event_timestamp", "network_events", ["event_timestamp"])
    op.create_index("ix_network_events_src_ip", "network_events", ["src_ip"])
    op.create_index("ix_network_events_dest_ip", "network_events", ["dest_ip"])
    op.create_index("ix_network_events_severity", "network_events", ["severity"])
    op.create_index("ix_network_events_community_id", "network_events", ["community_id"])
    op.create_index("idx_network_events_engine_type", "network_events", ["source_engine", "event_type"])

    op.create_table(
        "ml_model_versions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("model_name", sa.String(100), nullable=False),
        sa.Column("version", sa.String(30), nullable=False),
        sa.Column("algorithm", sa.String(50), nullable=False),
        sa.Column("dataset_name", sa.String(100)),
        sa.Column("f1_score", sa.Float()),
        sa.Column("precision", sa.Float()),
        sa.Column("recall", sa.Float()),
        sa.Column("false_positive_rate", sa.Float()),
        sa.Column("metrics", sa.JSON()),
        sa.Column("is_active", sa.Boolean(), default=True),
        sa.Column("trained_at", sa.DateTime()),
    )

    op.create_table(
        "alerts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("source_engine", sa.String(20), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(20)),
        sa.Column("src_ip", sa.String(45)),
        sa.Column("src_port", sa.Integer()),
        sa.Column("dest_ip", sa.String(45)),
        sa.Column("dest_port", sa.Integer()),
        sa.Column("protocol", sa.String(15)),
        sa.Column("signature", sa.String(255)),
        sa.Column("category", sa.String(120)),
        sa.Column("community_id", sa.String(100)),
        sa.Column("confidence_score", sa.Float()),
        sa.Column("model_version_id", sa.String(36), sa.ForeignKey("ml_model_versions.id"), nullable=True),
        sa.Column("alert_metadata", sa.JSON()),
        sa.Column("is_suppressed", sa.Boolean(), default=False),
        sa.Column("is_demo", sa.Boolean(), default=False),
        sa.Column("created_at", sa.DateTime()),
        sa.Column("updated_at", sa.DateTime()),
    )
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index("ix_alerts_status", "alerts", ["status"])
    op.create_index("ix_alerts_community_id", "alerts", ["community_id"])

    op.create_table(
        "alert_events",
        sa.Column("alert_id", sa.String(36), sa.ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("event_id", sa.String(36), sa.ForeignKey("network_events.id", ondelete="CASCADE"), primary_key=True),
    )

    op.create_table(
        "alert_status_history",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), sa.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("username", sa.String(50)),
        sa.Column("old_status", sa.String(20)),
        sa.Column("new_status", sa.String(20), nullable=False),
        sa.Column("comment", sa.Text()),
        sa.Column("created_at", sa.DateTime()),
    )

    op.create_table(
        "analyst_notes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_id", sa.String(36), sa.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("user_name", sa.String(50)),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime()),
    )

    op.create_table(
        "detection_rules_metadata",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("rule_sid", sa.String(50), nullable=False, unique=True),
        sa.Column("engine", sa.String(20), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("category", sa.String(120)),
        sa.Column("severity", sa.Integer()),
        sa.Column("enabled", sa.Boolean(), default=True),
        sa.Column("description", sa.Text()),
        sa.Column("updated_at", sa.DateTime()),
    )

    op.create_table(
        "allowlist_rules",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("match_type", sa.String(30), nullable=False),
        sa.Column("match_value", sa.String(255), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(50)),
        sa.Column("is_active", sa.Boolean(), default=True),
        sa.Column("created_at", sa.DateTime()),
    )

    op.create_table(
        "reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("report_type", sa.String(50), nullable=False),
        sa.Column("format", sa.String(10)),
        sa.Column("filters", sa.JSON()),
        sa.Column("content", sa.JSON()),
        sa.Column("generated_by", sa.String(50)),
        sa.Column("generated_at", sa.DateTime()),
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("username", sa.String(50)),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("target_resource", sa.String(120)),
        sa.Column("details", sa.JSON()),
        sa.Column("created_at", sa.DateTime()),
    )

    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("value", sa.String(500), nullable=False),
        sa.Column("description", sa.String(255)),
        sa.Column("updated_at", sa.DateTime()),
    )


def downgrade() -> None:
    for tbl in [
        "system_settings",
        "audit_logs",
        "reports",
        "allowlist_rules",
        "detection_rules_metadata",
        "analyst_notes",
        "alert_status_history",
        "alert_events",
        "alerts",
        "ml_model_versions",
        "network_events",
        "collectors",
        "sensors",
        "users",
        "roles",
    ]:
        op.drop_table(tbl)
