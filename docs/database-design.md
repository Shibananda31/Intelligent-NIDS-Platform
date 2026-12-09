# Database Schema Design

All tables support both **PostgreSQL 16** (primary production/D:-drive portable engine) and **SQLite** (lightweight test fallback) via SQLAlchemy 2.0 + Alembic migrations.

```mermaid
erDiagram
    roles ||--o{ users : assigns
    users ||--o{ audit_logs : performs
    users ||--o{ analyst_notes : writes
    users ||--o{ alert_status_history : updates
    sensors ||--o{ collectors : hosts
    sensors ||--o{ network_events : captures
    network_events ||--o{ alert_events : evidence_for
    alerts ||--o{ alert_events : correlates
    alerts ||--o{ alert_status_history : tracks
    alerts ||--o{ analyst_notes : contains
    ml_model_versions ||--o{ alerts : generates

    roles {
        string id PK
        string name UK "admin | analyst | viewer"
        string description
        json permissions
    }

    users {
        string id PK
        string username UK
        string email UK
        string password_hash
        string role_id FK
        string role "admin | analyst | viewer"
        boolean is_active
        timestamp created_at
    }

    sensors {
        string id PK
        string name UK
        string hostname
        string ip_address
        string sensor_type "suricata | zeek | dual"
        string status "online | offline | degraded"
        string environment "windows-native | wsl2 | ubuntu-vm | demo"
        timestamp last_seen
    }

    collectors {
        string id PK
        string sensor_id FK
        string name
        string engine "suricata | zeek"
        string log_format "eve_json | zeek_tsv | zeek_json"
        string source_path
        bigint last_offset
        string last_inode
        integer events_ingested
        integer parse_errors
        string status "healthy | idle | error | disabled"
        string last_error
        timestamp last_run_at
    }

    network_events {
        string id PK
        string sensor_id FK
        string source_engine "suricata | zeek"
        string event_type "alert | conn | dns | http | ssl | tls | notice | weird | flow"
        timestamp event_timestamp
        string src_ip
        integer src_port
        string dest_ip
        integer dest_port
        string protocol
        string app_protocol
        integer severity
        string signature
        string category
        string community_id
        string event_hash UK
        json raw_event
        timestamp created_at
    }

    alerts {
        string id PK
        string title
        string description
        string source_engine "suricata | zeek | ml | correlated"
        integer severity "1=Critical, 2=High, 3=Medium, 4=Low, 5=Info"
        string status "new | investigating | resolved | false_positive"
        string src_ip
        integer src_port
        string dest_ip
        integer dest_port
        string protocol
        string signature
        string category
        string community_id
        float confidence_score
        string model_version_id FK
        json alert_metadata
        boolean is_suppressed
        timestamp created_at
        timestamp updated_at
    }

    alert_events {
        string alert_id PK, FK
        string event_id PK, FK
    }

    alert_status_history {
        string id PK
        string alert_id FK
        string user_id FK
        string username
        string old_status
        string new_status
        text comment
        timestamp created_at
    }

    analyst_notes {
        string id PK
        string alert_id FK
        string user_id FK
        string user_name
        text note
        timestamp created_at
    }

    detection_rules_metadata {
        string id PK
        string rule_sid UK
        string engine "suricata | zeek | ml"
        string name
        string category
        integer severity
        boolean enabled
        text description
        timestamp updated_at
    }

    allowlist_rules {
        string id PK
        string match_type "ip | signature | community_id"
        string match_value
        text reason
        string created_by
        boolean is_active
        timestamp created_at
    }

    ml_model_versions {
        string id PK
        string model_name
        string version
        string algorithm
        string dataset_name
        float f1_score
        float precision
        float recall
        float false_positive_rate
        json metrics
        boolean is_active
        timestamp trained_at
    }

    reports {
        string id PK
        string title
        string report_type "summary | alerts | ml_evaluation"
        string format "json | csv | pdf"
        json filters
        json content
        string generated_by
        timestamp generated_at
    }

    audit_logs {
        string id PK
        string user_id FK
        string username
        string action
        string target_resource
        json details
        timestamp created_at
    }

    system_settings {
        string key PK
        string value
        string description
        timestamp updated_at
    }
```

## Indexes
- `idx_network_events_timestamp` on `network_events(event_timestamp)`
- `idx_network_events_src_ip` on `network_events(src_ip)`
- `idx_network_events_dest_ip` on `network_events(dest_ip)`
- `idx_network_events_engine_type` on `network_events(source_engine, event_type)`
- `idx_network_events_severity` on `network_events(severity)`
- `idx_network_events_community_id` on `network_events(community_id)`
- `idx_alerts_status_severity` on `alerts(status, severity)`
- `idx_alerts_community_id` on `alerts(community_id)`
