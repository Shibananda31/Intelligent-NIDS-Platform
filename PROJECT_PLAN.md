# Final-Year B.Tech IT Project Plan

## Project Title
**Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning**

## Scope & Defensive Commitment
This is a strictly defensive network-security monitoring and analytics application. It monitors only networks, packet captures, or sanitized logs that the operator owns or is explicitly authorized to assess. No offensive, exploit, credential-harvesting, evasion, or unauthorized traffic-blocking capabilities are included.

## Deployment Constraint (D: Drive Native First)
Per workspace requirements, all project files, Python virtual environments, Node.js dependencies, local databases, logs, and ML artifacts reside strictly inside `D:\Desktop\Intelligent-NIDS-Platform\` without requiring an Ubuntu VM or C: drive installations. Optional Suricata/Zeek Linux sensor configurations are provided for users who later connect an authorized Linux sensor writing logs into the shared `data/` directory.

## Phases & Status
- **Phase 0 — Workspace & Machine Audit:** Audited Windows 11 host (`D:` 83.69 GB free, Python 3.13/3.14, Node v26.13.1, Git 2.55.0) and created clean directory hierarchy strictly on `D:`.
- **Phase 1 — Upstream Research & Licensing:** Audited Suricata (`suricata-8.0.8`, GPL-2.0), Zeek (`v9.0.2`, BSD-3-Clause), Wazuh (`v4.14.11`, GPL-2.0/AGPL-3.0), Security Onion (`3.4.0`, ELv2), and NetBox (`v4.7.6`, Apache-2.0); documented in `LICENSES_AND_ATTRIBUTION.md`.
- **Phase 2 — Architecture & Design:** Completed architecture, data-flow, ER schema, API specification, and D:-drive-only deployment guides.
- **Phase 3 — Infrastructure & Tooling:** Set up `D:`-drive Python 3.13 `.venv`, local PostgreSQL/SQLite persistence + Alembic migrations, and helper scripts.
- **Phase 4 — Backend Implementation:** FastAPI REST API, Suricata EVE JSON parser, Zeek TSV + JSON parsers, rotation-safe collector, Community ID & 5-tuple correlation engine, RBAC auth, allowlist/suppression, and CSV/PDF reporting.
- **Phase 5 — Frontend Implementation:** Original React + TypeScript + Tailwind + Recharts dark-first SOC dashboard with 13 pages and Demo Mode indicator.
- **Phase 6 — Machine Learning Pipeline:** Scikit-learn Isolation Forest anomaly baseline + explainable feature contributions + reproducible evaluation metrics.
- **Phase 7 — Integration & Testing:** Unit tests, sample Suricata/Zeek log integration tests, frontend lint/build checks, and live API/UI verification.
- **Phase 8 — Documentation & Delivery:** User guide, testing/validation report, final-year report outline, and verified run instructions.
