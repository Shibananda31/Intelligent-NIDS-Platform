---
marp: true
theme: default
paginate: true
size: 16:9
style: |
  section {
    font-family: 'Segoe UI', 'Liberation Sans', sans-serif;
    font-size: 18px;
    padding: 32px 44px;
  }
  h1, h2 {
    color: #0f172a;
    border-bottom: 2px solid #0284c7;
    padding-bottom: 6px;
  }
  table {
    font-size: 14px;
  }
---

<!-- Slide 1 -->
<div align="center">

![VSSUT Burla Crest](report_assets/vssut_logo.jpeg)

# Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning

**Platform Name:** SentinelNIDS *(Strictly Defensive NIDS + NSM + Explainable ML)*  

| Student Details | Supervision & Institution |
| :--- | :--- |
| **Name:** Shibananda Bhotora | **Supervisor:** Dr. Santi Kumari Behera *(Assistant Professor, Dept. of CSE)* |
| **Registration No.:** 2302080031 | **Department:** Computer Science & Engineering |
| **Branch:** Information Technology | **University:** Veer Surendra Sai University of Technology (VSSUT), Burla |
| **Session:** 2025–2026 | **Slide Deck:** 13 Slides (Aligned with VSSUT B.Tech Project Report) |

</div>

---

<!-- Slide 2 -->
# 1. INTRODUCTION

- **Modern Network Challenge:** Campus and enterprise networks face continuous reconnaissance scans, brute-force attempts, DNS tunneling, and suspicious TLS/C2 connections that coarse perimeter firewalls fail to inspect at the session and application layer.
- **Complementary Dual-Engine Telemetry:**
  - **Suricata `7.0.3` (IDS):** Multi-threaded signature engine answering *"Which known attack signature or rule triggered?"* via structured **EVE JSON**.
  - **Zeek `9.0.2` (NSM):** Programmable traffic analyzer answering *"What happened across the full session?"* across `conn`, `dns`, `http`, `ssl`, `notice`, and `weird` logs.
- **The SentinelNIDS Platform:** An original, strictly defensive hybrid platform uniting **Suricata + Zeek (`Ubuntu-NIDS` WSL2)** with **Python (FastAPI)**, **PostgreSQL `16.15`**, **Scikit-learn (`IsolationForest`)**, and a **13-view React + TypeScript SOC console** isolated cleanly on `D:\Desktop\Intelligent-NIDS-Platform\`.

**Figure Mapping:** **Figure 1** — *Real Working Hybrid Deployment Topology (`D:`-Drive Windows 11 + `Ubuntu-NIDS`)* *(New Diagram)*

![Figure 1: Real Working Hybrid Deployment Topology](presentation_assets/fig_real_working_topology.png)

---

<!-- Slide 3 -->
# 2. MOTIVATION

1. **Fragmented Log Silos:** Running Suricata and Zeek independently forces analysts to manually correlate `eve.json` alerts with TSV/JSON session logs using CLI tools (`jq`/`grep`).
2. **Heavy Enterprise SIEM Overhead:** Turnkey platforms like Security Onion or full Elastic/Wazuh clusters require dedicated Linux servers (16–32 GB+ RAM), impractical for standard student laptops.
3. **Rule Stagnation & Lack of Safe Replay:** Static test rules miss current threats, while academic labs need a safe offline **PCAP Replay** path without attacking live networks.
4. **Black-Box Machine Learning Distrust:** Unexplained `0/1` ML anomaly alerts overwhelm analysts without showing *which* traffic features deviated from baseline norms.
5. **Drive & Reproducibility Constraints:** Windows 11 lab setups need zero `C:`-drive expansion and deterministic `D:`-drive execution across Linux sensors and Windows web apps.

**Figure Mapping:** **Figure 2** — *Live SentinelNIDS Security Operations Overview Dashboard (`LIVE SENSOR MODE`)* *(Real Website Figure)*

![Figure 2: Live Security Operations Overview](presentation_assets/live_ui_overview.png)

---

<!-- Slide 4 -->
# 3. RESEARCH OBJECTIVES

- **Primary Objective:** Design, implement, and validate a lightweight, strictly defensive **Intelligent NIDS & Security Monitoring Platform** combining dual-engine log ingestion, standardized cross-engine correlation, explainable ML anomaly scoring, and SOC incident reporting.
- **Specific Technical Objectives:**
  1. **Dual-Engine & Dual-Format Ingestion:** Parse Suricata `eve.json` and Zeek (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) in both **JSON** and **`#fields`/`#types` ASCII TSV**, with rotation-safe byte-offset tailing.
  2. **Unified Normalization & Persistence:** Build a **15-table PostgreSQL 16 schema** (SQLAlchemy 2.0 + Alembic) indexed by timestamps, IPs, severity, and **Community ID v1**, with SHA-256 deduplication.
  3. **Conservative Correlation:** Link Suricata alerts and Zeek sessions within a **60-second window** (`0.95` Community ID / `0.85` 5-tuple confidence) with auditable allowlist suppression.
  4. **Explainable ML Baseline:** Train a leakage-free `IsolationForest` (`StandardScaler` fit on benign flows only) surfacing **Top-3 Z-score feature deviations** per alert.
  5. **Automated Threat Feeds & Offline PCAP Replay:** Integrate **ET Open + Abuse.ch SSLBL/Feodo** (`1,152` active rules) and `suricata -r` / `zeek -Cr` PCAP replay.
  6. **Full-Stack SOC UI & Reporting:** Deliver a JWT RBAC (`Admin`, `Analyst`, `Viewer`) 13-page React UI exporting filtered **CSV, JSON, and ReportLab PDF** reports.

**Figure Mapping:** **Figure 3** — *Live FastAPI OpenAPI 3.1 / Swagger Endpoint Documentation (`127.0.0.1:8000/docs`)* *(Real Website Figure)*

![Figure 3: Live FastAPI Swagger UI](presentation_assets/live_swagger_api.png)

---

<!-- Slide 5 -->
# 4. LITERATURE SURVEY

- **Signature IDS (Suricata — OISF, GPL-2.0):** Multi-threaded packet inspection with EVE JSON telemetry; strong at known signatures, weak on unruled behavioral deviations.
- **Network Security Monitoring (Zeek — BSD-3-Clause):** Rich event-driven protocol summaries (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`); lacks built-in unified web triage.
- **Enterprise SIEMs (Wazuh `4.14.11` & Security Onion `3.4.0`):** Powerful centralized XDR/Elastic/SOC stacks, but heavy hardware footprint; studied purely for architectural workflow inspiration (zero code reused).
- **Academic ML Benchmarks & Unsupervised Detection:**
  - **Isolation Forest** *(Liu, Ting, & Zhou, IEEE ICDM 2008)*: Isolates statistical outliers efficiently using random tree partitions trained solely on normal baseline traffic.
  - **UNSW-NB15** *(Moustafa & Slay, 2015)* & **CIC-IDS2017** *(Sharafaldin et al., 2018)*: Highlight risks of class imbalance and scaler data leakage if fit before train/test splitting.

### Comparative Analysis of Existing Systems vs. Proposed SentinelNIDS

| Criterion | Suricata Standalone | Zeek Standalone | Security Onion / Wazuh | **Proposed SentinelNIDS** |
| :--- | :---: | :---: | :---: | :---: |
| **Signature Rule Alerts** | Yes (`eve.json`) | Limited | Yes | **Yes (`1,152` ET Open + Abuse.ch + Custom)** |
| **Deep Protocol Metadata** | Partial | Extensive (`TSV/JSON`) | Yes | **Yes (Dual JSON + `#fields` TSV Parsers)** |
| **Cross-Engine Correlation** | No | No | Heavy Elastic Rules | **Yes (Community ID v1 + 60s Window)** |
| **Explainable ML Layer** | No | No | External / Pro | **Yes (Isolation Forest + Z-Score Factors)** |
| **Laptop (`D:`-Drive) Footprint** | CLI Only | Linux Only | 16–32 GB+ Server | **Yes (`Ubuntu-NIDS` WSL2 + Python + React)** |

---

<!-- Slide 6 -->
# 5. PROPOSED APPROACH — System Architecture & Data Model

- **Hybrid Dual-Runtime Architecture (`D:`-Drive Isolated):**
  - **Sensor Layer (`Ubuntu-NIDS`):** Runs **Suricata `7.0.3`** (`eth0` promiscuous + `-r` replay) with compiled `combined.rules` (`1,152` rules) alongside **Zeek `9.0.2`** (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`).
  - **Ingestion & Normalization Layer (FastAPI):** Rotation-safe `FileCollectorService` and `PcapReplayService` normalize events using **Community ID v1 (`SHA-1`)** and **SHA-256** deduplication.
  - **Dual Intelligence Layer:** Conservative **Correlation Engine** + supplemental **Isolation Forest ML** stored across **15 normalized PostgreSQL 16 tables** (`alembic` managed) and exposed via JWT RBAC APIs to a **13-view React UI**.

**Figure Mapping:**
- **Figure 4** — *Proposed System Architecture — SentinelNIDS (Live Hybrid Platform)* *(New Architecture Diagram)*
- **Figure 5** — *15-Table Normalized Relational Database ER Schema* *(Previous Diagram — `report_assets/04_database_er_diagram.png`)*

| ![Figure 4: Proposed Live System Architecture](presentation_assets/fig_live_architecture.png) | ![Figure 5: Database ER Schema](report_assets/04_database_er_diagram.png) |
| :---: | :---: |
| *Figure 4: Proposed Live Hybrid System Architecture* | *Figure 5: 15-Table Relational Database ER Schema (Previous Diagram)* |

---

<!-- Slide 7 -->
# 6. PROPOSED APPROACH — Detection, Correlation & Triage Workflow

- **9-Stage End-to-End Processing Pipeline:**
  1. **Capture & Replay:** Live `eth0` telemetry or uploaded `.pcap/.pcapng` processed via `suricata -r` & `zeek -Cr`.
  2. **Rotation-Safe Collection:** Tracks byte offsets, inode, and truncation so log rotations never drop or duplicate lines.
  3. **Canonical Community ID v1:** Computes symmetric `1:...` hashes across forward/reverse `(src_ip, src_port, dst_ip, dst_port, proto)` tuples to unify Suricata alerts with Zeek sessions.
  4. **Conservative Correlation:** Links alerts within `60s` (`0.95` confidence for Community ID match, `0.85` for 5-tuple) into `alert_events` evidence tables while enforcing auditable allowlist rules.
  5. **Analyst Governance:** Immutable `alert_status_history`, investigation notes, and `audit_logs` under strict RBAC.

**Figure Mapping:**
- **Figure 6** — *9-Stage End-to-End Detection, Threat Feed & Triage Workflow* *(New Workflow Diagram)*
- **Figure 7** — *Operational Sequence Diagram (Ingestion to Triage)* *(Previous Diagram — `report_assets/05_sequence_alert_triage.png`)*

| ![Figure 6: End-to-End Detection and Triage Workflow](presentation_assets/fig_end_to_end_workflow.png) | ![Figure 7: Operational Sequence Diagram](report_assets/05_sequence_alert_triage.png) |
| :---: | :---: |
| *Figure 6: 9-Stage Live Detection & Triage Workflow* | *Figure 7: Alert Triage Operational Sequence (Previous Diagram)* |

---

<!-- Slide 8 -->
# 7. PROPOSED APPROACH — Live Threat Feeds, PCAP Replay & Explainable ML

- **Live Threat Intelligence Sync (`ThreatFeedService`):** Automated HTTP sync compiles **ET Open** (`Scan: 286`, `DNS: 26`, `ICMP: 14`, `Web: 721`), **Abuse.ch SSLBL JA3** (`97`), **Feodo Tracker** (`5`), and custom local rules (`3`) into **1,152 active signatures**, with one-click live reload into Suricata (`POST /api/v1/sensors/restart-ubuntu`).
- **Safe Offline PCAP Replay (`PcapReplayService`):** Analysts upload captures (Wireshark SampleCaptures / NETRESEC / lab PCAPs) through the web UI to evaluate live detections safely.
- **Explainable Isolation Forest Pipeline (`n_estimators=150`, `contamination=0.02`):**
  - Extracts 8 connection features (`duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `src_port`, `dest_port`, `proto_code`), fits `StandardScaler` exclusively on normal flows (zero leakage), and computes **per-feature Z-score deviations** (`z = (x - μ) / σ`) so analysts inspect *why* a flow was flagged.

**Figure Mapping:**
- **Figure 8** — *ML Anomaly Detection & Explainable Z-Score Pipeline* *(Previous Diagram — `report_assets/03_correlation_and_ml_pipeline.png`)*
- **Figure 9A & 9B** — *Live Sensors, Threat Feeds & PCAP Replay Console (`/sensors`)* *(Real Website Figures)*

| ![Figure 8: Explainable ML Pipeline](report_assets/03_correlation_and_ml_pipeline.png) | ![Figure 9A: Live Sensors & Feeds UI](presentation_assets/live_ui_sensors_live.png) | ![Figure 9B: PCAP Replay & Free Sources UI](presentation_assets/live_ui_sensors_pcap.png) |
| :---: | :---: | :---: |
| *Figure 8: ML Z-Score Pipeline (Previous)* | *Figure 9A: Live Sensors & 1,152 Rules* | *Figure 9B: PCAP Replay & Collectors* |

---

<!-- Slide 9 -->
# 8. EXPERIMENTAL RESULTS — Full-Stack Verification, Feeds & PCAP Replay

All backend tests, frontend builds, live PostgreSQL 16 + `Ubuntu-NIDS` daemons, threat feed updates, and offline PCAP replays passed cleanly after final edits strictly on `D:\`:

| Verification Suite / Endpoint | Observed Experimental Result | Status |
| :--- | :--- | :---: |
| **Backend `pytest` Suite (`Python 3.13.7`)** | **8 / 8 tests passed in `7.68s`** (Parsers, Community ID symmetry, Rotation Collector, API Correlation, CSV/PDF) | **PASSED** |
| **Frontend Build (`tsc && vite build`)** | Exit code `0`, `2,190` modules compiled (`dist/` assets) | **PASSED** |
| **Live Health & DB (`check_health.ps1`)** | `status: healthy`, `database: connected` (`PostgreSQL 16.15`), `demo_mode: false`, `ml_model_available: true` | **PASSED** |
| **Threat Feed Compiler (`/feeds/update`)** | **1,152 active signatures** compiled (`ET Open` + `Abuse.ch` + `Custom`), **0 failed rules** in `suricata.log` | **PASSED** |
| **Live Sensor Reload (`/sensors/restart-ubuntu`)** | `suricata_live: true` (`eth0`) & `zeek_live: true` (`eth0`) verified running concurrently | **PASSED** |
| **Live Telemetry Snapshot (`/`)** | **918 live events** (`0` demo fixtures), **7 collectors** polling cleanly | **PASSED** |
| **PCAP Replay (`/pcap/replay`, `lab_sample.pcap`)** | `suricata_events: 7`, `zeek_events: 3`, `events_inserted: 10`, `alerts_created: 2`, `ml_alerts_created: 2`, `parse_errors: 0` | **PASSED** |

**Figure Mapping:** **Figure 10** — *Live Unified Network Events Table (`918` Normalized Live Events across Suricata & Zeek)* *(Real Website Figure)*

![Figure 10: Live Unified Network Events](presentation_assets/live_ui_events.png)

---

<!-- Slide 10 -->
# 9. EXPERIMENTAL RESULTS — ML Evaluation & Live SOC Triage Evidence

- **Held-Out ML Baseline Evaluation (`924` benign training flows; `396` stratified test flows: `360` normal, `36` anomaly):**
  - **Precision:** `0.8421` (`84.21%`) | **Recall:** `0.8889` (`88.89%`) | **F1-Score:** `0.8649` | **False Positive Rate:** `0.0167` (`1.67%`)
  - **Confusion Matrix:** `TN = 354`, `TP = 32`, `FP = 6`, `FN = 4`
- **Live Explainability in Production:** Every ML indicator displays ranked z-score attributions directly in Alert Detail (e.g., `src_port=133 (-5.79σ)`, `orig_bytes=0 (-2.13σ)`), allowing analysts to confirm or suppress safely.

**Figure Mapping:**
- **Figure 11** — *ML Confusion Matrix & Metrics Chart* *(Previous Diagram — `report_assets/06_ml_evaluation_charts.png`)*
- **Figure 12** — *Live Unified Alert Management Queue (`/alerts`)* *(Real Website Figure)*
- **Figure 13** — *Live Alert Detail & Z-Score Explainability (`/alerts/{id}`)* *(Real Website Figure)*
- **Figure 14** — *Live ML Detection Console (`/ml`)* *(Real Website Figure)*

| ![Figure 11: ML Evaluation Charts](report_assets/06_ml_evaluation_charts.png) | ![Figure 12: Live Alerts Queue](presentation_assets/live_ui_alerts.png) | ![Figure 13: Alert Detail Z-Scores](presentation_assets/live_ui_alert_detail.png) | ![Figure 14: Live ML Console](presentation_assets/live_ui_ml_detection.png) |
| :---: | :---: | :---: | :---: |
| *Fig 11: ML Metrics (Previous)* | *Fig 12: Live Alerts Queue* | *Fig 13: Z-Score Detail UI* | *Fig 14: Live ML Console* |

---

<!-- Slide 11 -->
# 10. CONCLUSIONS

- **Unified Hybrid NIDS Achieved:** Successfully designed, implemented, and validated **SentinelNIDS**, unifying **Suricata `7.0.3`**, **Zeek `9.0.2`**, **PostgreSQL `16.15`**, **Python FastAPI**, **Scikit-learn Isolation Forest**, and **React + TypeScript** into a single cohesive SOC platform.
- **Solved Core Practical Gaps:**
  - Eliminated log silos via **Community ID v1** cross-engine linking (`0.95` / `0.85` confidence) and **SHA-256** rotation-safe deduplication.
  - Replaced static test rules with automated **ET Open + Abuse.ch** threat feeds (**1,152 active signatures**, `0` syntax errors) and safe offline **PCAP Replay**.
  - Replaced opaque ML alerts with transparent **Z-score feature attribution** and explicit investigation disclaimers (`86.49%` F1, `1.67%` FPR).
- **Reproducible Academic Engineering:** Operates end-to-end strictly inside `D:\Desktop\Intelligent-NIDS-Platform\` on Windows 11 + `Ubuntu-NIDS`, verified by `8/8` automated tests, clean Vite build (`2,190` modules), and live telemetry captures.

---

<!-- Slide 12 -->
# 11. FUTURE SCOPE

1. **Real-Time WebSocket / SSE Alert Streaming:** Push newly correlated and ML alerts to connected SOC dashboards with sub-second latency instead of periodic polling.
2. **Distributed Multi-Sensor Probe Grid:** Deploy headless Linux Suricata + Zeek probes across campus VLAN SPAN/mirror ports streaming telemetry into a central **PostgreSQL 16 + TimescaleDB** cluster.
3. **Supervised Multi-Class Threat Classification:** Pair the unsupervised Isolation Forest baseline with calibrated **LightGBM / Random Forest** classifiers trained on verified **UNSW-NB15** and **CIC-IDS2017** attack categories (`DoS`, `Recon`, `Exploits`, `C2`).
4. **Encrypted Traffic Fingerprinting Expansion:** Deepen **JA3/JA4** TLS client/server fingerprint correlation in Zeek alongside automated Abuse.ch feed updates.
5. **Human-Approved Dry-Run Prevention Workflow:** Introduce an explicitly gated, RBAC-audited firewall rule staging queue with dry-run simulation and timed rollback (preserving strict defensive safety).

---

<!-- Slide 13 -->
# 12. REFERENCES & FIGURE INDEX

### Key References (IEEE Format)
1. **Open Information Security Foundation (OISF)**, *"Suricata User Guide — EVE JSON Output Format,"* 2026. [Online]. Available: https://docs.suricata.io/
2. **The Zeek Project**, *"Zeek Network Security Monitor Documentation & Logging Framework (v9.0.2),"* 2026. [Online]. Available: https://docs.zeek.org/
3. **Corelight**, *"Community ID Flow Hashing Specification v1,"* [Online]. Available: https://github.com/corelight/community-id-spec
4. **Proofpoint Emerging Threats & Abuse.ch**, *"ET Open Ruleset, SSL Blacklist (SSLBL), and Feodo Tracker Feeds,"* 2026. Available: https://rules.emergingthreats.net/open/ , https://sslbl.abuse.ch/ , https://feodotracker.abuse.ch/
5. **Wazuh Inc. & Security Onion Solutions**, *"Wazuh (v4.14.11) & Security Onion (v3.4.0) NSM/SIEM Architectures,"* 2026.
6. **F. T. Liu, K. M. Ting, and Z.-H. Zhou**, *"Isolation Forest,"* *Proc. 8th IEEE ICDM*, Pisa, Italy, 2008, pp. 413–422.
7. **N. Moustafa and J. Slay**, *"UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems,"* *Proc. IEEE MilCIS*, 2015, pp. 1–6.
8. **I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani**, *"Toward Generating a New Intrusion Detection Dataset (CIC-IDS2017),"* *Proc. ICISSP*, 2018, pp. 108–116.
9. **F. Pedregosa et al.**, *"Scikit-learn: Machine Learning in Python,"* *JMLR*, vol. 12, pp. 2825–2830, 2011.
10. **S. Ramírez**, *"FastAPI Modern Python Web Framework Documentation,"* [Online]. Available: https://fastapi.tiangolo.com/

### Slide-to-Figure Quick Reference Matrix
| Figure | Slide | Source Type | Asset Path |
| :--- | :---: | :--- | :--- |
| **Fig 1:** Real Working Hybrid Deployment Topology | Slide 2 | **New Working Diagram** | `docs/presentation_assets/fig_real_working_topology.png` |
| **Fig 2:** Live Overview Dashboard | Slide 3 | **Real Website Figure** | `docs/presentation_assets/live_ui_overview.png` |
| **Fig 3:** Live FastAPI Swagger UI | Slide 4 | **Real Website Figure** | `docs/presentation_assets/live_swagger_api.png` |
| **Fig 4 & 5:** Live Architecture + ER Schema | Slide 6 | **New Architecture + Previous Diagram** | `presentation_assets/fig_live_architecture.png`, `report_assets/04_database_er_diagram.png` |
| **Fig 6 & 7:** 9-Stage Workflow + Sequence Diagram | Slide 7 | **New Workflow + Previous Diagram** | `presentation_assets/fig_end_to_end_workflow.png`, `report_assets/05_sequence_alert_triage.png` |
| **Fig 8 & 9:** ML Z-Score Pipeline + Live Sensors/Feeds/PCAP UI | Slide 8 | **Previous Diagram + Real Website** | `report_assets/03_correlation_and_ml_pipeline.png`, `presentation_assets/live_ui_sensors_live.png`, `live_ui_sensors_pcap.png` |
| **Fig 10:** Live Unified Network Events UI | Slide 9 | **Real Website Figure** | `docs/presentation_assets/live_ui_events.png` |
| **Fig 11–14:** ML Metrics + Live Alerts, Detail & ML Console | Slide 10 | **Previous Chart + Real Website** | `report_assets/06_ml_evaluation_charts.png`, `presentation_assets/live_ui_alerts.png`, `live_ui_alert_detail.png`, `live_ui_ml_detection.png` |
