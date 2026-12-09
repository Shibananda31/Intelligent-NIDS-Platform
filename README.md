# Intelligent Network Intrusion Detection and Security Monitoring Platform

A defensive final-year B.Tech IT network security monitoring application that unifies **Suricata** IDS alerts, **Zeek** protocol metadata (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`), **Python/FastAPI** normalization & correlation, **Scikit-learn** explainable anomaly detection, and a **React + TypeScript + Tailwind CSS** SOC dashboard.

> **D: Drive & Windows-Native Guarantee:** Everything in this workspace runs strictly inside `D:\Desktop\Intelligent-NIDS-Platform\` without requiring an Ubuntu VM or C: drive installations.

---

## Key Features
- **Suricata Integration (`eve.json`):** Rotation-safe incremental log tailing and file upload, severity normalization, deduplication, and payload preservation.
- **Zeek Integration (JSON & TSV):** Parses both Zeek JSON lines and Zeek TSV ASCII headers (`#fields`, `#types`) across `conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, and `weird.log`.
- **Event Normalization & Conservative Correlation:** Unified PostgreSQL/SQLite schema with Community ID v1 and 5-tuple matching within a configurable time window.
- **Alert Triage & Allowlist Management:** Status workflow (`new`, `investigating`, `resolved`, `false_positive`), status history, analyst notes, and auditable suppression rules.
- **Explainable ML Anomaly Layer:** Scikit-learn `IsolationForest` pipeline with z-score feature contributions, confidence score, and enable/disable toggle.
- **SOC Web Dashboard (13 Views):** Dark/light theme, Demo Mode banner, live filters, Recharts visualizations, CSV & PDF report exports, and RBAC (`admin`, `analyst`, `viewer`).

---

## Exact Startup Commands (Windows PowerShell on `D:`)

```powershell
# 1. Keep caches on D: drive
$Root = "D:\Desktop\Intelligent-NIDS-Platform"
$env:PIP_CACHE_DIR = "$Root\.cache\pip"
$env:npm_config_cache = "$Root\.cache\npm"
$env:TMP = "$Root\.cache\tmp"
$env:TEMP = "$Root\.cache\tmp"

# 2. First-time setup (venv, migrations, ML baseline, frontend build)
powershell -ExecutionPolicy Bypass -File "$Root\scripts\setup\setup_windows.ps1"

# 3. Start Backend (port 8000) and Frontend (port 5173)
powershell -ExecutionPolicy Bypass -File "$Root\scripts\start\start_all.ps1"

# 4. Verify health
powershell -ExecutionPolicy Bypass -File "$Root\scripts\healthcheck\check_health.ps1"
```

- **Dashboard URL:** http://localhost:5173
- **Swagger API Docs:** http://127.0.0.1:8000/docs
- **Default Demo Credentials:**
  - Admin: `admin` / `Admin@1234`
  - Analyst: `analyst` / `Analyst@1234`
  - Viewer: `viewer` / `Viewer@1234`

---

## Running Tests & Verification

```powershell
# Backend unit & API integration tests
cd D:\Desktop\Intelligent-NIDS-Platform\backend
.\.venv\Scripts\python.exe -m pytest -v tests/ ..\tests\integration\

# Frontend TypeScript check & production build
cd D:\Desktop\Intelligent-NIDS-Platform\frontend
npm run lint
npm run build
```

---

## Project Limitations
- **Monitoring Only (No Auto-Blocking):** Initial release focuses on defensive detection, correlation, and triage; no automatic firewall blocking is performed.
- **Windows Host Without Ubuntu:** Zeek does not run natively on Windows; on Windows-only deployments, Zeek logs are ingested via Demo Mode fixtures, uploaded logs, or an optional external Linux/WSL2 sensor writing to `D:\Desktop\Intelligent-NIDS-Platform\data\`.
- **Encrypted Traffic:** TLS traffic exposes metadata (SNI, cipher, version, flow sizes) rather than decrypted payload content.
- **ML Scope:** Isolation Forest anomaly alerts represent statistical flow deviations for analyst investigation, not guaranteed proof of an attack.
