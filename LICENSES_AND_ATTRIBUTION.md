# Licenses and Attribution

This project (**Intelligent Network Intrusion Detection and Security Monitoring Platform**) is an independently developed defensive network-security monitoring application. It is **not** officially affiliated with, endorsed by, or derived from Suricata (OISF), Zeek, Wazuh, Security Onion Solutions, or NetBox.

---

## 1. Upstream Repositories Inspected (Research & Integration Reference)

| Project | Repository URL | Inspected Tag / Branch | License | How Used in This Project | Source Code Copied? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Suricata** | https://github.com/OISF/suricata | `suricata-8.0.8` (`main`) | **GPL-2.0** (GNU General Public License v2.0) | External IDS/NSM sensor engine integrated via documented `eve.json` output and standard `suricata.yaml` configuration. | **No** (integrated as an external service/tool via JSON logs). |
| **Zeek** | https://github.com/zeek/zeek | `v9.0.2` (`master`) | **BSD-3-Clause** (UC Regents / LBNL / ICSI) | External NSM engine integrated via documented TSV/JSON logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `weird.log`) and `local.zeek` policy loads. | **No** (integrated as an external service/tool via structured logs). |
| **Wazuh** | https://github.com/wazuh/wazuh | `v4.14.11` (`main`) | **GPL-2.0** and **AGPL-3.0-or-later** (`src/engine/` is AGPL-3.0; shared libs dual-licensed) | Information architecture and SOC dashboard layout inspiration only (KPI summary, alert triage, sensor health). | **No** (copyleft license respected; all UI/backend code written independently). |
| **Security Onion** | https://github.com/Security-Onion-Solutions/securityonion | `3.4.0-20261102` (`3/main`) | **Elastic License 2.0 (ELv2)** | Public workflow and SOC console conceptual reference only (events, alerts, hunting, case status). | **No** (ELv2 restrictions respected; zero code, assets, or branding copied). |
| **NetBox** | https://github.com/netbox-community/netbox | `v4.7.6` (`main`) | **Apache-2.0** | Optional UI layout reference for structured tables, sidebar navigation, and status indicators. | **No** (original React/Tailwind components written independently). |

> **Repository Cloning Policy:** In accordance with project guidelines, massive upstream source repositories (600 MB+ combined) were inspected directly via the GitHub API and official documentation rather than cloned wholesale into `vendor/upstream-checkouts/`. Upstream engines are consumed as packaged/containerized dependencies via documented interfaces.

---

## 2. Application Stack & Core Library Licenses

All third-party libraries used by this platform are installed as standard package dependencies:

- **Backend (Python):** FastAPI (MIT), Uvicorn (BSD-3-Clause), SQLAlchemy (MIT), Alembic (MIT), Pydantic (MIT), psycopg / psycopg2-binary (LGPL-3.0), PyJWT / python-jose / pwdlib / passlib / bcrypt (MIT/BSD/Apache-2.0), scikit-learn (BSD-3-Clause), pandas (BSD-3-Clause), numpy (BSD-3-Clause), pytest (MIT).
- **Frontend (TypeScript/React):** React (MIT), TypeScript (Apache-2.0), Vite (MIT), Tailwind CSS (MIT), Recharts (MIT), Lucide Icons (ISC).
- **Database:** PostgreSQL (PostgreSQL License — permissive).

*(Exact pinned dependency versions and licenses will be recorded in `backend/requirements.txt` and `frontend/package.json` during implementation.)*

---

## 3. Datasets (ML Module — Attribution Placeholder)

Public research datasets (such as CIC-IDS2017 or UNSW-NB15) will only be used after verifying their terms of use and academic citation requirements in `ml/datasets/README.md`.
