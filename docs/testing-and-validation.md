# Testing and Validation Report

## 1. Test Coverage
- **Unit Tests (`backend/tests/test_parsers.py`):**
  - Community ID v1 symmetry verification.
  - Suricata EVE JSON alert parsing and severity mapping.
  - Malformed JSON resilience (no crash, explicit parse error returned).
  - Zeek JSON log parsing (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`).
  - Zeek ASCII TSV header (`#separator`, `#fields`, `#types`) and row parsing.
- **API & Correlation Integration Tests (`backend/tests/test_api_and_correlation.py`):**
  - `/api/health` readiness.
  - JWT login authentication and RBAC enforcement.
  - Sample Suricata + Zeek ingestion, duplicate-event deduplication, and Demo Mode flag.
  - Cross-engine correlation linking Suricata + Zeek evidence events.
  - Alert status triage, status history, and analyst notes.
  - CSV and PDF (`%PDF`) report exports.
- **File Collector & Rotation Tests (`tests/integration/test_file_collector_rotation.py`):**
  - Incremental file tailing, log rotation/truncation detection, and Zeek TSV file ingestion.
- **Frontend Verification (`frontend/`):**
  - TypeScript strict check (`npm run lint` / `tsc --noEmit`).
  - Production Vite bundle build (`npm run build`).
