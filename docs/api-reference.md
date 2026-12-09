# REST API Reference & Specification

Base prefix: `/api/v1` (with `/api/health` alias for root health probing).

## Health & System
- `GET /api/health` and `GET /api/v1/health` — Backend, database connectivity, demo mode, and ML readiness check.

## Authentication & Administration (Module H)
- `POST /api/v1/auth/login` — Authenticate username/password and return JWT bearer token.
- `GET /api/v1/auth/me` — Get current user profile and role (`admin`, `analyst`, `viewer`).
- `GET /api/v1/users` — List platform users and roles (Admin only).
- `POST /api/v1/users` — Create user with hashed password and assigned role (Admin only).
- `GET /api/v1/settings` — Read system settings (`demo_mode`, `ml_enabled`, `correlation_window_seconds`, log paths).
- `PATCH /api/v1/settings` — Update system settings with audit trail (Admin only).
- `GET /api/v1/audit-logs` — Query administrative and analyst audit trail.

## Overview Dashboard & Analytics (Modules A & G)
- `GET /api/v1/dashboard/summary` — Total events, alert severity breakdown, sensor/collector health, detection status, recent alerts, demo mode flag (`start_time`, `end_time` filters).
- `GET /api/v1/analytics/protocols` — Protocol & application protocol distribution.
- `GET /api/v1/analytics/top-talkers` — Top source and destination IP addresses.
- `GET /api/v1/analytics/events-timeline` — Time-bucketed event & alert counts.
- `GET /api/v1/analytics/engine-comparison` — Suricata vs. Zeek vs. ML vs. Correlated counts.

## Events, Connections & DNS (Modules B, C & D)
- `GET /api/v1/events` — Unified normalized event search (`source_engine`, `event_type`, `severity`, `src_ip`, `dest_ip`, `protocol`, `q`, `start_time`, `end_time`, `page`, `limit`).
- `GET /api/v1/events/{id}` — Normalized event details and preserved `raw_event`.
- `GET /api/v1/connections` — Filtered network connection view (`conn`, `flow`).
- `GET /api/v1/dns` — Filtered DNS query/response activity view (`dns`).

## Alerts, Triage & Allowlisting (Module E)
- `GET /api/v1/alerts` — Filtered alert queue (`status`, `severity`, `source_engine`, `q`, `include_suppressed`, `start_time`, `end_time`, `page`, `limit`).
- `GET /api/v1/alerts/{id}` — Alert details, correlated event evidence, status history, and analyst notes.
- `PATCH /api/v1/alerts/{id}/status` — Update alert status (`new`, `investigating`, `resolved`, `false_positive`) with history & audit log.
- `POST /api/v1/alerts/{id}/notes` — Append analyst investigation note.
- `GET /api/v1/allowlist` — List active allowlist/suppression rules.
- `POST /api/v1/allowlist` — Create suppression rule with reason and audit trail.
- `DELETE /api/v1/allowlist/{id}` — Deactivate/remove suppression rule.
- `GET /api/v1/rules` — View `detection_rules_metadata`.

## Sensors, Collectors & Ingestion (Modules B & C)
- `GET /api/v1/sensors` — List registered sensors and status.
- `GET /api/v1/collectors` — Collector health, source paths, ingested counts, and parser error logs.
- `POST /api/v1/collectors/poll` — Trigger incremental tail/ingestion from configured Suricata EVE & Zeek log paths.
- `POST /api/v1/collectors/upload` — Upload a sanitized `eve.json` or Zeek log file for safe ingestion & correlation.
- `POST /api/v1/demo/ingest-sample` — Import supplied sanitized demo Suricata + Zeek logs (`DEMO_MODE=true`).

## Machine Learning (Module F)
- `GET /api/v1/ml/status` — Active model version, algorithm, dataset metadata, metrics (precision, recall, F1, FPR, confusion matrix), and enabled toggle.
- `GET /api/v1/ml/anomalies` — List ML anomaly alerts with feature contribution explanations and confidence scores.
- `POST /api/v1/ml/toggle` — Enable/disable ML inference layer (Admin/Analyst).

## Reports & Export (Module G)
- `GET /api/v1/reports` — List saved reports.
- `POST /api/v1/reports/export` — Generate and download report (`format`: `json`, `csv`, or `pdf`) with date filters and metadata.
