<!--
  VSSUT Burla B.Tech Project Report (Markdown Edition for Manual Word Assembly)
  Recommended Word Formatting:
    - Paper: Letter / A4 (8.5 x 11 in), Margins: Top 0.92 in, Bottom 0.75 in, Left 0.92 in, Right 0.54 in
    - Body Font: Times New Roman, 12 pt, 1.5 Line Spacing, Justified
    - Heading 1: Times New Roman, 18–24 pt Bold
    - Heading 2: Times New Roman, 14–16 pt Bold
    - Page breaks placed between front-matter sections and major chapters (indicated by `---`)
    - Editable Draw.io diagrams available in: docs/diagrams/*.drawio
    - Rendered PNG figures & screenshots available in: docs/report_assets/*.png
-->

<div align="center">

# Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning

*Project submitted in partial fulfillment for the requirement of the degree of Bachelor of Technology in Information Technology / Computer Science & Engineering*

**By**  
**Shibananda Bhotora**  
*(Registration No.: 2302080031)*  
**Branch: Information Technology**

**Under the Supervision of**  
**Dr. Santi Kumari Behera**  
*(Assistant Professor, Department of Computer Science & Engineering)*

![VSSUT Burla Crest](report_assets/vssut_logo.jpeg)

**DEPARTMENT OF COMPUTER SCIENCE & ENGINEERING,**  
**VEER SURENDRA SAI UNIVERSITY OF TECHNOLOGY,**  
**BURLA, SAMBALPUR – 768018**  
**[2025–2026]**

</div>

---

<div align="center">

![VSSUT Burla Crest](report_assets/vssut_logo.jpeg)

**Department of Computer Science and Engineering**  
**Veer Surendra Sai University of Technology, Burla, Odisha**

## Certificate of Examination

</div>

**Name:** Shibananda Bhotora  
**Registration Number:** 2302080031  
**Branch:** Information Technology  
**Title of the Project:** *Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning*

This is to certify that the project report entitled **“Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning”** submitted by **Shibananda Bhotora** (Regd. No. **2302080031**) of Information Technology / Computer Science & Engineering Branch, Veer Surendra Sai University of Technology, Burla, Odisha has been examined by us. We are satisfied with the quality and correctness of the work.

<br>

**Date:** \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **HOD, Department of CSE**  
**Place:** VSSUT, Burla &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **VSSUT, Burla**

---

<div align="center">

![VSSUT Burla Crest](report_assets/vssut_logo.jpeg)

**Department of Computer Science and Engineering**  
**Veer Surendra Sai University of Technology, Burla, Odisha**

## Supervisor’s Certificate

</div>

This is to certify that the Project work entitled **“Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning”** is being submitted by **Shibananda Bhotora**, Regd. No. **2302080031**, to the Department of Computer Science & Engineering, Veer Surendra Sai University of Technology, Burla, in partial fulfillment of the requirement for the degree of Bachelor of Technology in Information Technology / Computer Science & Engineering during the academic year **2025–2026**. It is an original report carried out by him under my supervision.

<br>

**Date:** \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **Supervisor**  
**Place:** VSSUT, Burla &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; **Dr. Santi Kumari Behera**  
&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; *(Assistant Professor, Dept. of CSE)*

---

## Declaration

I hereby declare that the project titled **“Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning”** submitted to Veer Surendra Sai University of Technology, Burla for the award of the degree of Bachelor of Technology in Information Technology / Computer Science & Engineering is a result of original work carried out in this report. I also declare that the work has not been submitted, in whole or in part, to any other university or institution as an exercise for a degree or any other qualification.

| Date & Place | Student Details |
| :--- | :--- |
| **Date:** \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ <br> **Place:** VSSUT, Burla | **Name:** Shibananda Bhotora <br> **Regd. Number:** 2302080031 <br> **Branch:** Information Technology |

---

## Acknowledgment

I would like to express my sincere gratitude to my supervisor, **Dr. Santi Kumari Behera**, Assistant Professor, Department of Computer Science & Engineering, for her invaluable guidance, constant support, patience, and constructive suggestions, all of which greatly contributed to the successful design and completion of this project.

I would like to thank the **Head of the Department (HOD), Department of Computer Science and Engineering**, for providing encouragement and departmental support to carry out this project work. I extend my gratitude to all faculty and staff members of the Department of Computer Science and Engineering at Veer Surendra Sai University of Technology (VSSUT), Burla, for their technical assistance and academic encouragement.

I am deeply thankful to the **Vice-Chancellor, VSSUT, Burla**, for providing the institutional facilities and academic environment required during our candidature. Finally, I would like to thank my friends and family members for their unconditional support and motivation throughout this work.

| Date & Place | Student Details |
| :--- | :--- |
| **Date:** \_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_ <br> **Place:** VSSUT, Burla | **Name:** Shibananda Bhotora <br> **Regd. Number:** 2302080031 <br> **Branch:** Information Technology |

---

## Abstract

Modern enterprise and campus networks generate massive volumes of heterogeneous telemetry spanning packet-level intrusion alerts, transport-layer connection flows, DNS queries, HTTP transactions, and TLS handshakes. Security teams frequently deploy **Suricata** for high-speed signature-based intrusion detection and **Zeek** for rich protocol metadata logging. However, operating these engines independently produces fragmented log silos (`eve.json` alongside TSV/JSON `conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, and `weird.log`) without a unified correlation layer, explainable behavioral analytics, or streamlined analyst triage workflow.

This project presents the design and implementation of **SentinelNIDS**, an integrated, strictly defensive **Intelligent Network Intrusion Detection and Security Monitoring Platform** built with **Python (FastAPI)**, **SQLAlchemy/Alembic**, **Scikit-learn**, and **React + TypeScript + Tailwind CSS**. The platform ingests and normalizes both Suricata EVE JSON records and Zeek JSON/TSV logs into a unified 15-table relational database schema indexed by timestamps, IP endpoints, severity, and **Community ID v1** flow hashes. A rotation-safe incremental file collector prevents data loss on log rotation while computing deterministic SHA-256 hashes for duplicate suppression.

To reduce analyst fatigue while maintaining evidentiary transparency, a conservative **Correlation Engine** links Suricata alerts with supporting Zeek session records within a configurable 60-second window using Community ID v1 or exact 5-tuple matching, recording explicit confidence scores (`0.95` for Community ID, `0.85` for 5-tuple) and matched evidence fields. Complementing rule-based detection, an optional **Scikit-learn Isolation Forest** pipeline analyzes numerical connection features (`duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `src_port`, `dest_port`, `proto_code`) trained without data leakage exclusively on normal flows. Rather than presenting opaque black-box predictions, the ML layer computes per-feature standardized z-score deviations to explain why a flow was flagged as a statistical anomaly for analyst investigation.

The resulting 13-view Security Operations Center (SOC) web dashboard delivers role-based access control (`Admin`, `Analyst`, `Viewer`), real-time search, alert status workflows with analyst notes and auditable allowlist suppression rules, CSV and PDF report generation, and an explicit **Demo Mode** for reproducible evaluation on Windows 11 hosts without requiring dedicated packet-capture hardware or an Ubuntu virtual machine. Automated unit and integration tests verify parser resilience, correlation accuracy, report exports, and ML evaluation reproducibility (`F1 = 0.8649`, `FPR = 0.0167` on baseline calibration benchmarks).

**Keywords:** Network Intrusion Detection System (NIDS), Suricata, Zeek, Community ID v1, FastAPI, Machine Learning, Isolation Forest, Explainable AI, Security Operations Center (SOC), Event Correlation.

---

## Contents

| Section | Title | Page |
| :---: | :--- | :---: |
| — | Title Page | I |
| — | Certificate of Examination | II |
| — | Supervisor’s Certificate | III |
| — | Declaration | IV |
| — | Acknowledgment | V |
| — | Abstract | VI |
| — | Contents | VII |
| — | List of Figures | VIII |
| — | List of Tables | IX |
| — | Abbreviations | X |
| **1** | **Introduction** | **1** |
| 1.1 | Background of Network Intrusion Detection and Security Monitoring | 1 |
| 1.2 | Need for Unified Multi-Engine Monitoring | 2 |
| 1.3 | Importance of Conservative Correlation and Explainable ML | 2 |
| 1.4 | Motivation of the Project | 3 |
| 1.5 | Overview of the Proposed System | 3 |
| 1.6 | Report Organization | 4 |
| **2** | **Literature Review / Existing System** | **5** |
| 2.1 | Signature-Based Intrusion Detection: Suricata and Snort | 5 |
| 2.2 | Network Security Monitoring Framework: Zeek | 5 |
| 2.3 | Integrated SIEM and SOC Platforms: Wazuh and Security Onion | 6 |
| 2.4 | Machine Learning Approaches in Network Anomaly Detection | 7 |
| 2.5 | Limitations of Existing Systems and Research Gap | 7 |
| 2.6 | Comparative Analysis of Existing Systems | 8 |
| **3** | **Problem Statement and Objectives** | **9** |
| 3.1 | Problem Statement | 9 |
| 3.2 | Operational and Visibility Challenges | 9 |
| 3.3 | Primary Objective | 10 |
| 3.4 | Specific Objectives | 10 |
| 3.5 | Scope, Defensive Ethics, and Deployment Constraints | 11 |
| **4** | **Proposed System and Methodology** | **12** |
| 4.1 | Proposed System Architecture | 12 |
| 4.2 | End-to-End Event Ingestion and Triage Workflow | 13 |
| 4.3 | Suricata EVE JSON and Zeek JSON/TSV Parsing Methodology | 14 |
| 4.4 | Event Normalization, Deduplication, and Community ID v1 | 15 |
| 4.5 | Conservative Correlation Engine and Allowlist Suppression | 16 |
| 4.6 | Machine Learning Anomaly Pipeline and Z-Score Explainability | 17 |
| **5** | **System Design** | **19** |
| 5.1 | System Architecture and Windows `D:`-Drive Deployment Topology | 19 |
| 5.2 | Data Flow Diagram (DFD) | 19 |
| 5.3 | Use Case Specification (Admin, Analyst, Viewer) | 20 |
| 5.4 | Sequence Diagram | 20 |
| 5.5 | Relational Database Design (15 Normalized Tables) | 21 |
| 5.6 | REST API Design | 23 |
| 5.7 | SOC Dashboard UI/UX Design (13 Pages) | 24 |
| **6** | **Implementation** | **25** |
| 6.1 | Development Environment Setup (`D:`-Drive Isolation) | 25 |
| 6.2 | Suricata & Zeek Parser Implementation | 25 |
| 6.3 | Rotation-Safe File Collector Implementation | 26 |
| 6.4 | Correlation Engine & ML Inference Implementation | 27 |
| 6.5 | FastAPI Backend, RBAC Security & Reporting Implementation | 27 |
| 6.6 | React + TypeScript + Tailwind Frontend Implementation | 28 |
| **7** | **Results, Testing, and Validation** | **29** |
| 7.1 | Automated Unit and Integration Test Results | 29 |
| 7.2 | Frontend Type-Check and Production Build Validation | 30 |
| 7.3 | Live Stack Smoke Test and Demo Ingestion Results | 30 |
| 7.4 | ML Evaluation Metrics and Confusion Matrix Analysis | 31 |
| 7.5 | Live Application and API Evidence | 32 |
| **8** | **Advantages, Limitations, and Future Scope** | **33** |
| 8.1 | Advantages of the Proposed System | 33 |
| 8.2 | Project Scope and Honest Limitations | 33 |
| 8.3 | Future Scope | 34 |
| **9** | **Conclusion** | **35** |
| **10** | **References** | **36** |
| **11** | **Plagiarism Report** | **37** |

---

## List of Figures

| Figure | Description | Section |
| :--- | :--- | :---: |
| **Figure 1** | High-Level System Architecture Diagram of SentinelNIDS combining Suricata, Zeek, FastAPI, Scikit-learn, and React (`docs/diagrams/01_system_architecture.drawio`). | 4.1 |
| **Figure 2** | End-to-End Event Ingestion, Deduplication, Correlation, and Triage Workflow DFD (`docs/diagrams/02_event_workflow_dfd.drawio`). | 4.2 |
| **Figure 3** | Scikit-learn Isolation Forest Inference and Explainable Z-Score Contribution Pipeline (`docs/diagrams/03_correlation_and_ml_pipeline.drawio`). | 4.6 |
| **Figure 4** | Relational Database Entity-Relationship Schema Overview across 15 Normalized Tables (`docs/diagrams/04_database_er_diagram.drawio`). | 5.5 |
| **Figure 5** | Operational Sequence Diagram for Log Ingestion, Correlation, Analyst Triage, and CSV/PDF Reporting (`docs/diagrams/05_sequence_alert_triage.drawio`). | 5.4 |
| **Figure 6** | Held-Out Test Split Confusion Matrix and Evaluation Metrics (`Precision`, `Recall`, `F1-Score`, `FPR`) for the Isolation Forest Baseline (`docs/report_assets/06_ml_evaluation_charts.png`). | 7.4 |
| **Figure 7** | Live SentinelNIDS SOC Authentication Interface captured from the running React + TypeScript Frontend (`docs/report_assets/07_ui_login.png`). | 7.5 |
| **Figure 8** | Live FastAPI Interactive OpenAPI/Swagger Endpoint Documentation served at `/docs` (`docs/report_assets/08_swagger_api.png`). | 7.5 |
| **Figure 9** | Live Security Operations Overview Dashboard displaying KPIs, timeline chart, severity breakdown, top talkers, and recent alerts (`docs/report_assets/09_ui_overview.png`). | 7.5 |
| **Figure 10** | Live Unified Alert Management Queue combining Suricata, Correlated, and ML anomaly alerts (`docs/report_assets/10_ui_alerts.png`). | 7.5 |
| **Figure 11** | Live Alert Investigation View showing Community ID correlation (`95%`) and linked Suricata + Zeek evidence (`docs/report_assets/11_ui_alert_detail.png`). | 7.5 |
| **Figure 12** | Live Machine Learning Anomaly Detection View with held-out metrics, confusion matrix, and z-score feature explanations (`docs/report_assets/12_ui_ml_detection.png`). | 7.5 |
| **Figure 13** | Live Sensors & Log Collectors View showing healthy Suricata `7.0.3` and Zeek `9.0.2` ingestion into PostgreSQL `16.15` (`docs/report_assets/13_ui_sensors.png`). | 7.5 |

---

## List of Tables

| Table | Description | Section |
| :--- | :--- | :---: |
| **Table 2.1** | Comparative Analysis of Existing NIDS, NSM, and SIEM Platforms | 2.6 |
| **Table 4.1** | Normalized Event Schema (`network_events`) Field Mapping across Suricata and Zeek | 4.4 |
| **Table 4.2** | Suricata Severity Scale to Unified Platform Severity Mapping | 4.3 |
| **Table 5.1** | Role-Based Access Control (RBAC) Permission Matrix | 5.3 |
| **Table 5.2** | Summary of All 15 Relational Database Tables | 5.5 |
| **Table 5.3** | Core REST API Endpoints (`/api/v1`) and Authorization Roles | 5.6 |
| **Table 5.4** | SOC Dashboard Pages and Primary Analytical Capabilities | 5.7 |
| **Table 7.1** | Automated `pytest` Unit and Integration Test Suite Execution Results | 7.1 |
| **Table 7.2** | Live Stack End-to-End Smoke Test and Demo Ingestion Summary | 7.3 |
| **Table 7.3** | ML Baseline Evaluation Metrics and Confusion Matrix Breakdown | 7.4 |

---

## Abbreviations

| Abbreviation | Full Form |
| :--- | :--- |
| **AI** | Artificial Intelligence |
| **API** | Application Programming Interface |
| **CORS** | Cross-Origin Resource Sharing |
| **CSV** | Comma-Separated Values |
| **DFD** | Data Flow Diagram |
| **DNS** | Domain Name System |
| **ER** | Entity-Relationship |
| **EVE** | Extensible Event Format (Suricata JSON Log Format) |
| **FPR** | False Positive Rate |
| **HTTP** | Hypertext Transfer Protocol |
| **ICMP** | Internet Control Message Protocol |
| **IDS** | Intrusion Detection System |
| **IPS** | Intrusion Prevention System |
| **JSON** | JavaScript Object Notation |
| **JWT** | JSON Web Token |
| **ML** | Machine Learning |
| **NIDS** | Network Intrusion Detection System |
| **NSM** | Network Security Monitoring |
| **OISF** | Open Information Security Foundation |
| **ORM** | Object-Relational Mapping |
| **PCAP** | Packet Capture |
| **PDF** | Portable Document Format |
| **RBAC** | Role-Based Access Control |
| **REST** | Representational State Transfer |
| **SHA-256** | Secure Hash Algorithm 256-bit |
| **SIEM** | Security Information and Event Management |
| **SNI** | Server Name Indication |
| **SOC** | Security Operations Center |
| **SQL** | Structured Query Language |
| **TLS** | Transport Layer Security |
| **TSV** | Tab-Separated Values |
| **UI / UX** | User Interface / User Experience |
| **VSSUT** | Veer Surendra Sai University of Technology |

---

# 1. INTRODUCTION

## 1.1 Background of Network Intrusion Detection and Security Monitoring

Enterprise, academic, and cloud-connected networks face persistent threats ranging from automated vulnerability scanning and credential brute-forcing to DNS tunneling and unauthorized data exfiltration. Perimeter firewalls enforce coarse access-control policies based on IP addresses and ports, but they lack visibility into application-layer semantics, protocol anomalies, and multi-stage lateral behavior occurring within authorized traffic channels. Consequently, modern defensive cybersecurity architectures rely on **Network Intrusion Detection Systems (NIDS)** and **Network Security Monitoring (NSM)** engines to continuously inspect traffic and generate actionable telemetry.

Two open-source engines dominate defensive network monitoring today: **Suricata** (maintained by the Open Information Security Foundation, OISF) and **Zeek** (formerly Bro). Suricata excels at multi-threaded signature/rule-based inspection using Emerging Threats and custom rule sets, producing structured **Extensible Event Format (EVE) JSON** alerts and protocol events. Zeek, by contrast, is a passive programmable network analysis framework that transforms raw packet streams into rich, structured transaction logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `weird.log`). Rather than competing, Suricata and Zeek complement each other: Suricata answers *"which known signature or malicious rule triggered?"*, while Zeek answers *"what happened across the full network session before, during, and after the alert?"*

## 1.2 Need for Unified Multi-Engine Monitoring

Despite the complementary strengths of Suricata and Zeek, small and mid-sized organizations—as well as university cybersecurity laboratories—rarely achieve unified visibility across both engines. Without a centralized platform, analysts must manually correlate timestamps and IP tuples across raw JSON files (`eve.json`) and tab-separated ASCII logs (`conn.log`, `dns.log`). This manual correlation process is slow, error-prone, and scales poorly during security incidents. Furthermore, enterprise SIEM distributions such as Security Onion or full Elastic/Wazuh clusters demand substantial RAM, multi-node Linux infrastructure, and complex maintenance, making them inaccessible on lightweight student or single-host Windows workstations.

## 1.3 Importance of Conservative Correlation and Explainable Machine Learning

Traditional rule-based IDS engines struggle with two well-known operational challenges:
1. **Alert Isolation and Noise:** A single reconnaissance scan or HTTP exploit attempt often generates isolated alerts without linking the underlying connection duration, byte volume, DNS lookup, or TLS certificate metadata logged by Zeek.
2. **Novel or Statistical Anomalies:** Signature rules only match known patterns. Unusual high-volume outbound transfers or irregular flow timings may not match an explicit rule yet still warrant analyst review.

At the same time, naive application of Machine Learning (ML) in cybersecurity introduces a dangerous pitfall: black-box models that emit unexplainable alerts or falsely claim *"AI detected an attack"* on benign traffic spikes. A trustworthy monitoring platform must treat ML strictly as a **supplemental behavioral indicator** accompanied by transparent feature-level explanations (such as standardized z-score deviations from baseline traffic) and conservative cross-engine correlation backed by explicit match evidence.

## 1.4 Motivation of the Project

The motivation behind this final-year B.Tech project stems from bridging the gap between heavy enterprise SIEM platforms and isolated command-line security tools. Specifically:
- Academic and laboratory environments frequently run on Windows 11 laptops with constrained `C:` drive storage and without dedicated hardware SPAN ports or persistent Linux sensor VMs.
- Security students and junior SOC analysts need an integrated, understandable platform where **Suricata alerts**, **Zeek session metadata**, **Community ID correlation**, **explainable Scikit-learn anomaly detection**, and **incident triage workflows** coexist in one cohesive web application.
- Every analytical output—whether signature-based, correlated, or ML-generated—must remain auditable, non-destructive (monitoring and alerting first, without unauthorized traffic blocking), and reproducible through both live/uploaded logs and a clearly labeled Demo Mode.

## 1.5 Overview of the Proposed System

The proposed platform, **SentinelNIDS**, is an original defensive network-security monitoring application constructed with:
- **Backend Core:** Python 3.13 + **FastAPI** REST API + **SQLAlchemy 2.0** ORM + **Alembic** database migrations.
- **Persistence:** 15-table normalized schema supporting **PostgreSQL** and **SQLite** (configured strictly on `D:\Desktop\Intelligent-NIDS-Platform\` for lightweight standalone Windows execution).
- **Sensor Ingestion Layer:** Rotation-safe `FileCollectorService` and manual upload endpoints supporting Suricata `eve.json` and both Zeek JSON and ASCII TSV (`#fields`, `#types`) formats, with SHA-256 duplicate-event suppression and parser error tracking.
- **Correlation & ML Layer:** Conservative `CorrelationEngine` using **Community ID v1** (`SHA-1` 5-tuple standard) and exact 5-tuple window matching, paired with a Scikit-learn `IsolationForest` + `StandardScaler` inference module providing top-feature z-score explanations.
- **Frontend Dashboard:** Original dark-first (with light-mode toggle) **React 18 + TypeScript + Tailwind CSS + Recharts** SOC web console spanning 13 dedicated pages, including Overview, Live Events, Alerts, Alert Details, Connections, DNS Activity, Protocol Analytics, ML Detection, Reports (CSV & PDF), Sensors & Collectors, Settings, and Audit Logs.

## 1.6 Report Organization

This report is organized into ten chapters following standard university formatting:
- **Chapter 2** reviews existing IDS/NSM engines, enterprise SIEM platforms, ML anomaly methods, and identifies the research gap.
- **Chapter 3** formalizes the problem statement, objectives, and defensive scope.
- **Chapter 4** explains the proposed architecture, Draw.io workflows, parsing normalization, correlation logic, and ML explainability methodology.
- **Chapter 5** presents detailed system design artifacts including DFD, RBAC use cases, sequence flows, 15-table database schema, API specifications, and UI architecture.
- **Chapter 6** documents the implementation across backend parsers, collectors, correlation, ML pipeline, APIs, and React frontend.
- **Chapter 7** presents verified test results, ML evaluation metrics, confusion matrix analysis, and screenshots from the running application.
- **Chapter 8** discusses system advantages, honest operational limitations, and future enhancements.
- **Chapters 9–10** present the conclusion and formal references.

---

# 2. LITERATURE REVIEW / EXISTING SYSTEM

## 2.1 Signature-Based Intrusion Detection: Suricata and Snort

Signature-based Intrusion Detection Systems examine packet headers and reassembled application payloads against curated rule sets to identify known attack signatures, exploit payloads, policy violations, and malware command-and-control patterns. **Snort** pioneered lightweight open-source rule matching using a rule syntax defining protocol, source/destination IP/port tuples, direction operators, and payload `content` modifiers. **Suricata** (version `8.0.8` inspected via `OISF/suricata`, licensed under **GPL-2.0**) extends this paradigm with a multi-threaded packet processing pipeline, hardware-accelerated capture support, native HTTP/DNS/TLS application-layer parsers, and the structured **EVE JSON** output format.

Each Suricata `eve.json` line captures an atomic event (`alert`, `flow`, `dns`, `http`, `tls`, `anomaly`, `fileinfo`, or `stats`) tied together by a session `flow_id` and optionally a standardized `community_id` hash. While Suricata excels at deterministic threat identification with low latency, signature matching alone cannot detect novel behavioral deviations for which no rule exists, nor does a single alert line automatically expose all surrounding benign and suspicious protocol transactions.

## 2.2 Network Security Monitoring Framework: Zeek

**Zeek** (version `9.0.2` inspected via `zeek/zeek`, licensed under **BSD-3-Clause**) approaches traffic analysis from the perspective of **Network Security Monitoring (NSM)** rather than pure signature alerting. Instead of focusing primarily on binary pass/alert verdicts, Zeek executes event-driven policy scripts over parsed protocol streams to record structured transaction summaries:
- `conn.log`: Complete transport connection summaries including `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `orig_pkts`, and `resp_pkts`.
- `dns.log`: Domain queries, query types (`A`, `AAAA`, `TXT`), response codes (`NOERROR`, `NXDOMAIN`), TTLs, and answer records.
- `http.log` and `ssl.log`: HTTP methods, URIs, user-agents, status codes, TLS cipher suites, Server Name Indications (SNI), and certificate validation statuses.
- `notice.log` and `weird.log`: Behavioral policy notices (such as `SSH::Password_Guessing`) and malformed protocol observations.

By default, Zeek writes ASCII **Tab-Separated Values (TSV)** logs preceded by `#separator`, `#empty_field`, `#unset_field`, `#path`, `#fields`, and `#types` metadata directives; when `LogAscii::use_json = T` is configured, it emits newline-delimited JSON. Integrating both formats ensures compatibility across diverse sensor configurations.

## 2.3 Integrated SIEM and SOC Platforms: Wazuh and Security Onion

To centralize telemetry, organizations turn to Security Information and Event Management (SIEM) and unified SOC distributions:
- **Wazuh** (version `4.14.11` inspected via `wazuh/wazuh`, licensed under **GPL-2.0** and **AGPL-3.0-or-later**): Combines endpoint host intrusion detection agents with a central manager, rule engine, and OpenSearch/Elastic indexer dashboards for XDR and compliance monitoring.
- **Security Onion** (version `3.4.0` inspected via `Security-Onion-Solutions/securityonion`, licensed under **Elastic License 2.0 (ELv2)**): A turnkey Linux distribution bundling Suricata, Zeek, osquery, Elasticsearch, Logstash, Kibana, and Security Onion Console (SOC) for enterprise threat hunting and case management.
- **NetBox** (version `4.7.6` inspected via `netbox-community/netbox`, licensed under **Apache-2.0**): Demonstrates clean network infrastructure UI design patterns (structured sidebar navigation, sortable paginated tables, and status badges).

In accordance with licensing ethics and project design principles, Wazuh, Security Onion, and NetBox were studied strictly for architectural workflow inspiration; zero source code, proprietary branding, or UI assets were copied from them.

## 2.4 Machine Learning Approaches in Network Anomaly Detection

Academic intrusion detection research frequently benchmarks ML algorithms against labeled public datasets such as **UNSW-NB15** (Moustafa & Slay, 2015) and **CIC-IDS2017** (Sharafaldin et al., 2018). Supervised classifiers (Random Forests, Gradient Boosted Trees, Deep Neural Networks) achieve high accuracy on known attack classes within static datasets, but they often suffer from severe performance degradation when deployed on unseen network topologies or imbalanced traffic mixes—and can inadvertently memorize dataset-specific artifacts if preprocessing scalers are fit before train/test splitting (data leakage).

Unsupervised and one-class anomaly detectors—particularly **Isolation Forest** (Liu, Ting, & Zhou, 2008)—isolate observations that require fewer random feature splits in an ensemble of isolation trees. Isolation Forest is well-suited as a **supplemental anomaly layer** because it trains solely on benign baseline flows (`label == 0`), handles continuous flow features (`duration`, byte counts, packet counts, ports), and outputs a continuous `decision_function` score that can be paired with statistical z-score feature attribution for analyst interpretability.

## 2.5 Limitations of Existing Systems and Research Gap

Reviewing existing tools reveals four practical gaps addressed by this project:
1. **Heavy Infrastructure Overhead:** Full SIEM stacks (Security Onion / Elastic Stack) require high-RAM Linux servers (typically 16–32 GB+ RAM) and fail to operate cleanly on lightweight Windows 11 development machines without heavy VMs.
2. **Engine Silos in Standalone Deployments:** Running Suricata and Zeek individually leaves analysts without automated **Community ID v1** cross-engine linking or unified event search.
3. **Lack of Dual-Format Zeek Ingestion:** Many lightweight scripts assume JSON-only logs and break on Zeek's default `#fields`/`#types` TSV headers or log rotation.
4. **Opaque ML Outputs:** ML prototypes commonly output binary `0/1` predictions without confidence calibration, z-score feature explanations, or the ability to disable ML cleanly without breaking core IDS/NSM monitoring.

## 2.6 Comparative Analysis of Existing Systems

| Feature / Criterion | Suricata (Standalone) | Zeek (Standalone) | Security Onion | Wazuh | **Proposed SentinelNIDS** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Role** | Signature IDS/IPS | Protocol Metadata NSM | Full Enterprise NSM/SIEM | Endpoint XDR & SIEM | **Unified NIDS + NSM + ML SOC** |
| **Signature Rule Alerts** | Yes (`eve.json`) | Limited (`signatures`) | Yes (via Suricata) | Yes (Host/Log Rules) | **Yes (Suricata EVE Ingestion)** |
| **Rich Protocol Logs** | Partial (`http`, `dns`, `tls`) | Extensive (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) | Yes (via Zeek) | Host-centric | **Yes (Zeek TSV & JSON Ingestion)** |
| **Cross-Engine Correlation** | No | No | Yes (Elastic/SOC) | Rule-based | **Yes (Community ID v1 + 5-Tuple)** |
| **Explainable ML Layer** | No | No | Pro / External | No | **Yes (Isolation Forest + Z-Scores)** |
| **Lightweight Windows Host Support** | Partial (no unified UI) | No native Windows engine | No (Linux ISO/Grid) | Linux Manager | **Yes (Pure `D:`-Drive Python + React)** |
| **Demo Mode & Offline Upload** | Manual PCAP | Manual PCAP | Replay PCAP | Agent simulation | **Yes (Built-in Demo + Log Upload)** |
| **CSV / PDF Executive Reports** | No | No | Dashboards/CSV | CSV/PDF | **Yes (CSV, PDF, JSON with Filters)** |

---

# 3. PROBLEM STATEMENT AND OBJECTIVES

## 3.1 Problem Statement

Organizations, academic cybersecurity labs, and SOC analysts deploying open-source network security tools face fragmented telemetry across signature-based IDS alerts (Suricata) and deep protocol session logs (Zeek). Reviewing raw JSON and TSV files independently prevents rapid root-cause correlation, obscures multi-engine evidence, lacks standardized incident triage history, and provides no explainable behavioral anomaly scoring for unusual traffic flows. Furthermore, existing enterprise SIEM stacks require heavy Linux infrastructure that cannot easily run or be demonstrated on standard Windows 11 development hosts.

## 3.2 Operational and Visibility Challenges

1. **Format Heterogeneity:** Suricata outputs nested `eve.json` records with varying `event_type` schemas, whereas Zeek outputs either JSON lines or `#fields`/`#types` ASCII TSV logs with `-` unset markers and epoch timestamps.
2. **Duplicate & Rotation Risk:** Naive log readers re-ingest identical events on restart or crash when log files rotate or truncate.
3. **Evidence Fragmentation:** When an alert triggers in Suricata (e.g., an HTTP admin URI probe or SSH brute-force attempt), analysts need immediate access to the corresponding Zeek `conn.log`, `http.log`, or `notice.log` session records without running separate `jq` or `grep` commands.
4. **Unexplained ML False Positives:** Without feature-level attribution and explicit allowlist suppression, ML anomaly alerts overwhelm analysts and erode operational trust.

## 3.3 Primary Objective

To design, implement, and validate an **Intelligent Network Intrusion Detection and Security Monitoring Platform** that integrates **Suricata**, **Zeek**, **Python (FastAPI)**, **Scikit-learn**, and **React + TypeScript** into one unified, strictly defensive monitoring application featuring normalized event search, conservative cross-engine correlation, explainable ML anomaly detection, role-based alert triage, and automated CSV/PDF reporting.

## 3.4 Specific Objectives

1. **Dual-Engine Log Ingestion:** Implement robust parsers for Suricata `eve.json` and Zeek (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) supporting both JSON and ASCII TSV formats, alongside rotation-safe incremental tailing and manual file uploads.
2. **Unified Normalization & Persistence:** Design a 15-table relational schema managed by SQLAlchemy and Alembic migrations with indexes on timestamps, IPs, severity, engine, and **Community ID v1**, plus SHA-256 deduplication.
3. **Conservative Correlation & Allowlisting:** Correlate Suricata alerts and Zeek records within a configurable time window using Community ID v1 or exact 5-tuple matching while recording explicit correlation confidence and evidence links, and support auditable allowlist suppression rules.
4. **Explainable ML Baseline:** Train a leakage-free Scikit-learn `IsolationForest` pipeline evaluated via Precision, Recall, F1-score, Confusion Matrix, and False Positive Rate (FPR), and surface top z-score feature contributions in the alert detail view.
5. **Full-Stack SOC Web Interface & Reporting:** Build an accessible 13-page React/TypeScript dashboard with JWT authentication (`admin`, `analyst`, `viewer`), interactive Recharts visualizations, Demo Mode indicators, audit logs, and CSV/PDF report exports.
6. **Self-Contained `D:`-Drive Reproducibility:** Deliver automated setup, startup, healthcheck, and test suites that operate cleanly inside `D:\Desktop\Intelligent-NIDS-Platform\` on Windows 11 without requiring Ubuntu or `C:`-drive expansion.

## 3.5 Scope, Defensive Ethics, and Deployment Constraints

- **Strictly Defensive Scope:** The platform performs passive monitoring, log ingestion, correlation, anomaly scoring, and analyst alerting only. It explicitly excludes exploit execution, credential harvesting, stealth/persistence mechanisms, evasion techniques, and automated firewall/IPS traffic blocking.
- **Authorized Traffic Only:** Only sanitized sample fixtures, public academic datasets (UNSW-NB15 / CIC-IDS2017 schema), or explicitly authorized lab logs may be ingested.
- **No-Ubuntu Windows Deployment Constraint:** Per workspace requirements, the entire application stack (Python 3.13 `.venv`, Node.js `node_modules`, database, ML artifacts, and caches) resides strictly on `D:\Desktop\Intelligent-NIDS-Platform\`. While optional Suricata/Zeek Linux sensor configurations are provided under `integrations/`, the platform operates completely without Ubuntu via Demo Mode, local `D:` log paths, and web log uploads.

---

# 4. PROPOSED SYSTEM AND METHODOLOGY

## 4.1 Proposed System Architecture

SentinelNIDS follows a modular five-tier defensive monitoring architecture designed for deterministic log ingestion, strict provenance preservation, conservative correlation, and explainable anomaly detection.

![System Architecture Diagram](report_assets/01_system_architecture.png)  
*Figure 1: High-Level System Architecture Diagram of SentinelNIDS combining Suricata, Zeek, FastAPI, Scikit-learn, and React (editable source: `docs/diagrams/01_system_architecture.drawio`).*

The five architectural tiers operate as follows:
1. **Sensor & Fixture Tier:** Captures authorized traffic telemetry via Suricata `8.0` (`eve.json`) and Zeek `9.0` (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `weird.log`), or injects sanitized RFC 1918 / RFC 5737 demo fixtures (`data/sample/`) during standalone Windows evaluation.
2. **Collection & Parsing Tier (`backend/app/collectors/`, `backend/app/parsers/`):** Incrementally tails files with rotation/truncation detection, logs malformed lines without crashing, computes **Community ID v1** hashes, and produces SHA-256 `event_hash` fingerprints for deduplication.
3. **Correlation & ML Tier (`backend/app/correlation/`, `backend/app/ml/`):** Links multi-engine observations within a configurable 60-second window (`CORRELATION_WINDOW_SECONDS`), applies auditable allowlist suppression rules, and runs the Scikit-learn `IsolationForest` pipeline on connection flow features.
4. **Persistence & REST API Tier (`backend/app/models/`, `backend/app/api/`):** Persists normalized events, alerts, linked evidence, status history, notes, ML model versions, reports, and audit logs across 15 relational tables exposed via FastAPI with JWT Bearer RBAC.
5. **SOC Presentation Tier (`frontend/src/`):** Renders a 13-page dark-first React + TypeScript + Tailwind CSS + Recharts interface featuring live KPIs, searchable tables, alert investigation drawers, ML explainability tables, and one-click CSV/PDF report exports.

## 4.2 End-to-End Event Ingestion and Triage Workflow

Figure 2 illustrates the end-to-end operational workflow from raw log emission through analyst resolution and reporting (editable in `docs/diagrams/02_event_workflow_dfd.drawio`).

![End-to-End Event Ingestion Workflow](report_assets/02_event_workflow_dfd.png)  
*Figure 2: End-to-End Event Ingestion, Deduplication, Correlation, and Triage Workflow DFD (editable source: `docs/diagrams/02_event_workflow_dfd.drawio`).*

The pipeline executes in nine deterministic stages:
1. **Log Source Acquisition:** Raw lines arrive from local `eve.json` / Zeek log directories, browser file uploads (`/api/v1/collectors/upload`), or sanitized Demo Mode injection (`/api/v1/demo/ingest-sample`).
2. **Incremental Collection & Rotation Detection:** `FileCollectorService.read_incremental()` records the byte offset (`last_offset`) and a file rotation fingerprint (`inode:sha1_head`) so truncated or rotated logs automatically rewind to byte `0` without silent data loss.
3. **Engine-Specific Parsing:** `SuricataParser` and `ZeekParser` validate JSON objects or Zeek TSV headers (`#separator`, `#empty_field`, `#unset_field`, `#fields`, `#types`). Malformed lines increment `parse_errors` and log warnings without halting ingestion.
4. **Normalization & Deduplication:** Events are mapped into a common dictionary with UTC timestamps, standardized severity (`1–5`), Community ID v1 hash, and a SHA-256 `event_hash` unique constraint so re-reading files skips duplicates cleanly.
5. **Event Persistence:** Validated events are committed to `network_events` alongside preserved `raw_event` JSON payloads for forensic auditing.
6. **Conservative Correlation & Allowlisting:** `CorrelationEngine` evaluates Suricata `alert`/`anomaly` and Zeek `notice` events against existing telemetry within `±60s`, checking `AllowlistRule` entries before persisting alerts.
7. **ML Anomaly Scoring:** Connection flows (`conn`, `flow`) are passed to `MLInferenceService`, which computes normalized anomaly confidence and z-score feature deviations.
8. **Unified Alert Queue:** Generated alerts (`suricata`, `zeek`, `correlated`, or `ml`) are linked to supporting evidence rows via the many-to-many `alert_events` association table.
9. **SOC Analyst Triage & Reporting:** Authenticated analysts filter alerts, inspect raw evidence, update status (`new` -> `investigating` -> `resolved` / `false_positive`), record notes, and export timestamped CSV or PDF reports.

## 4.3 Suricata EVE JSON and Zeek JSON/TSV Parsing Methodology

Suricata emits newline-delimited JSON objects where top-level fields (`timestamp`, `flow_id`, `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `app_proto`, `community_id`) wrap an optional type-specific object (`alert`, `dns`, `http`, `tls`, `flow`, `anomaly`). Table 4.2 details how Suricata's native alert severity integers map onto SentinelNIDS's unified 5-level SOC scale.

| Suricata `alert.severity` | Meaning in Suricata | Unified Platform Severity | SOC Label |
| :---: | :--- | :---: | :--- |
| `1` | High Priority / Critical Exploit | `1` | **Critical** |
| `2` | Medium Priority / Suspicious Policy | `3` | **Medium** |
| `3` (or higher) | Low Priority / Informational | `4` | **Low** |
| Non-alert telemetry | Flow, DNS, HTTP, TLS Metadata | `5` | **Informational** |

*Table 4.2: Suricata Severity Scale to Unified Platform Severity Mapping.*

For **Zeek**, the platform supports both structured formats automatically inside `ZeekParser.parse_line()`:
- **Zeek JSON Format:** Reads ISO-8601 strings or Unix epoch floats (`ts`), extracts nested `id.orig_h` / `id.resp_h` or dotted keys (`"id.orig_h"`), maps `proto` and `service`, and translates `notice.log` (`SSH::Password_Guessing` -> Severity `2`) and `weird.log` (`bad_HTTP_version` -> Severity `4`) into actionable security telemetry.
- **Zeek ASCII TSV Format:** `ZeekTSVHeader` parses `#separator \x09`, `#empty_field (empty)`, `#unset_field -`, `#path`, `#fields`, and `#types` header lines, casting `port`/`count`/`int` to integers, `time`/`interval`/`double` to floats, `bool` (`T`/`F`) to booleans, and `vector`/`set` to lists while omitting `-` unset fields rather than inventing missing values.

## 4.4 Event Normalization, Deduplication, and Community ID v1

To correlate Suricata and Zeek records reliably even when a sensor lacks `community-id: true` in `suricata.yaml` or `community-id-logging.zeek` in `local.zeek`, `compute_community_id()` implements the open **Community ID v1** flow hashing specification directly in Python:
1. Encode source and destination IP addresses into network-byte-order binary (`AF_INET` / `AF_INET6`) via `socket.inet_pton()`.
2. Canonicalize endpoint direction so `(ip1, port1) <= (ip2, port2)`, guaranteeing identical hashes regardless of packet capture direction.
3. Pack the binary buffer: `seed (2B big-endian) || ip1 || ip2 || proto_num (1B) || padding (1B = 0) || port1 (2B) || port2 (2B)`.
4. Compute `SHA-1`, Base64-encode the digest, and prefix `"1:"` (e.g., `1:abc123...=`).

| Unified Field (`network_events`) | Suricata EVE JSON Source | Zeek Log Source (`conn` / `dns` / `http` / `ssl` / `notice`) |
| :--- | :--- | :--- |
| `source_engine` | `"suricata"` | `"zeek"` |
| `event_type` | `raw["event_type"]` (`alert`, `flow`, `dns`, `anomaly`) | Log path (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) |
| `event_timestamp` | Parsed UTC `raw["timestamp"]` | Parsed UTC `raw["ts"]` (epoch float or ISO-8601) |
| `src_ip` / `src_port` | `src_ip`, `src_port` | `id.orig_h` / `src`, `id.orig_p` |
| `dest_ip` / `dest_port` | `dest_ip`, `dest_port` | `id.resp_h` / `dst`, `id.resp_p` / `p` |
| `protocol` / `app_protocol` | `proto`, `app_proto` | `proto`, `service` |
| `severity` | Mapped (`1`, `3`, `4`, or `5`) | `2` (`notice` scan/SSH), `3` (`notice`), `4` (`weird`), `5` (metadata) |
| `signature` / `category` | `alert.signature` / `alert.category` | Derived observation string (e.g., `DNS TXT: ...`, `SSH::Password_Guessing`) |
| `community_id` | `raw["community_id"]` or computed v1 hash | `raw["community_id"]` or computed v1 hash |
| `event_hash` | `SHA-256("suricata:" + raw_line)` | `SHA-256("zeek:" + log_type + ":" + raw_line)` |

*Table 4.1: Normalized Event Schema (`network_events`) Field Mapping across Suricata and Zeek.*

## 4.5 Conservative Correlation Engine and Allowlist Suppression

Rather than aggressively merging unrelated alerts, `CorrelationEngine` applies strict evidentiary rules:
1. **Primary Trigger:** Only Suricata `alert` / `anomaly` events and Zeek `notice` events create rule-based security alerts. Supporting `conn`, `dns`, `http`, `ssl`, and `flow` events serve as contextual evidence.
2. **Community ID Match (`confidence = 0.95`):** Searches `network_events` within `[event_timestamp - window, event_timestamp + window]` (default `60s`) for records sharing the identical `community_id`.
3. **5-Tuple Fallback (`confidence = 0.85`):** When Community ID is unavailable, matches exact `(src_ip, src_port, dest_ip, dest_port, protocol)` within the configured time window.
4. **Single-Engine Observation (`confidence = 0.70`):** If no cross-engine match exists, raises the alert honestly as a single-engine detection without fabricating correlation claims.
5. **Auditable Allowlisting:** Active `allowlist_rules` (`ip`, `signature`, or `community_id`) mark matching alerts `is_suppressed = True` with the suppression reason stored in `alert_metadata`, preserving raw evidence for audit rather than silently deleting records.

## 4.6 Machine Learning Anomaly Pipeline and Z-Score Explainability

![ML Anomaly Pipeline](report_assets/03_correlation_and_ml_pipeline.png)  
*Figure 3: Scikit-learn Isolation Forest Inference and Explainable Z-Score Contribution Pipeline (editable source: `docs/diagrams/03_correlation_and_ml_pipeline.drawio`).*

To prevent training/testing leakage, `ml/training/train_isolation_forest.py` separates model development strictly from production ingestion:
1. **Feature Vector ($X \in \mathbb{R}^8$):** `duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `src_port`, `dest_port`, and `proto_code` (`TCP=6`, `UDP=17`, `ICMP=1`, `Other=0`).
2. **Leakage-Free Splitting:** Performs a 70/30 stratified `train_test_split` *before* any scaling. `StandardScaler` and `IsolationForest(n_estimators=150, contamination=0.02, random_state=42)` are fit exclusively on normal (`label == 0`) training flows.
3. **Confidence Calibration:** At runtime (`MLInferenceService.evaluate_event`), when `model.predict(scaled) == -1`, the raw `decision_function` score is mapped to a bounded indicator score:
   $$\text{anomaly\_score} = \text{clamp}(0.5 - \text{decision\_function},\; 0.0,\; 1.0)$$
4. **Z-Score Feature Explainability:** Using the training baseline mean $\mu_i$ and standard deviation $\sigma_i$ persisted in `model_metadata.json`, each feature's standardized deviation is ranked by $|z_i|$:
   $$z_i = \frac{x_i - \mu_i}{\sigma_i}$$
   The top contributing factors (for example, `orig_bytes=24500000 (+48.2σ vs baseline)`) are attached to `alert_metadata["ml_explanation"]` alongside an explicit notice that an ML anomaly score represents statistical deviation for analyst investigation, not definitive proof of an attack.

---

# 5. SYSTEM DESIGN

## 5.1 System Architecture and Windows `D:`-Drive Deployment Topology

In accordance with workspace hardware constraints (`D:` drive `82.82 GB` free vs. `C:` drive `6.46 GB` free) and the requirement to operate without requiring an Ubuntu virtual machine, all runtime components reside strictly inside `D:\Desktop\Intelligent-NIDS-Platform\`:
- **Python Environment:** `D:\Desktop\Intelligent-NIDS-Platform\backend\.venv` (Python `3.13.7`) with pip cache in `.cache\pip`.
- **Frontend Toolchain:** `D:\Desktop\Intelligent-NIDS-Platform\frontend\node_modules` (Vite + React 18 + TypeScript) with npm cache in `.cache\npm`.
- **Database Storage:** Alembic-managed SQLite (`backend/nids_platform.db`) for zero-install standalone operation, with full PostgreSQL 16 compatibility via `DATABASE_URL` and `docker-compose.yml`.
- **Optional Linux Sensors:** Reference `suricata.yaml` (`integrations/suricata/config/`), `custom.rules` (`integrations/suricata/rules/`), `node.cfg`, and `local.zeek` (`integrations/zeek/scripts/`) are provided for authorized external Linux/WSL2 sensors exporting logs into `data/imports/`.

## 5.2 Data Flow Diagram (DFD)

At **Level 0 (Context)**, external actors include **Network Sensors / Log Files** (providing Suricata EVE JSON and Zeek TSV/JSON telemetry), **Security Analysts / Admins** (performing triage, configuration, and exports), and **Viewers** (reading dashboards and reports). At **Level 1**, data flows sequentially through five core processes—*Log Collection & Validation*, *Normalization & Deduplication*, *Correlation & Allowlisting*, *ML Anomaly Scoring*, and *REST API / Reporting*—as illustrated in Figure 2.

## 5.3 Use Case Specification (`Admin`, `Analyst`, `Viewer`)

| Capability / Operation | Admin | Analyst | Viewer |
| :--- | :---: | :---: | :---: |
| View Overview, Events, Alerts, Connections, DNS, Analytics | Yes | Yes | Yes |
| Export CSV, PDF, and JSON Reports | Yes | Yes | Yes |
| Triage Alerts (`PATCH /alerts/{id}/status`) & Add Notes | Yes | Yes | No |
| Poll Collectors, Upload Log Files, Inject Demo Sample Data | Yes | Yes | No |
| Create / Remove Allowlist Suppression Rules & Toggle ML | Yes | Yes | No |
| View Audit Logs (`/api/v1/audit-logs`) | Yes | Yes | No |
| Manage Users (`POST /users`) & Update System Settings | Yes | No | No |

*Table 5.1: Role-Based Access Control (RBAC) Permission Matrix.*

## 5.4 Sequence Diagram

Figure 5 traces the end-to-end operational sequence across the React client, FastAPI JWT/RBAC layer, ingestion/correlation/ML pipeline, and relational database.

![Operational Sequence Diagram](report_assets/05_sequence_alert_triage.png)  
*Figure 5: Operational Sequence Diagram for Log Ingestion, Correlation, Analyst Triage, and CSV/PDF Reporting (editable source: `docs/diagrams/05_sequence_alert_triage.drawio`).*

## 5.5 Relational Database Design (15 Normalized Tables)

The relational schema is defined using SQLAlchemy 2.0 declarative models (`backend/app/models/nids.py`) and managed via Alembic (`backend/migrations/versions/0001_initial_schema.py`). Performance-critical indexes are placed on `network_events(event_timestamp)`, `src_ip`, `dest_ip`, `source_engine`, `event_type`, `severity`, `community_id`, and `alerts(status, severity)`.

![Database ER Schema](report_assets/04_database_er_diagram.png)  
*Figure 4: Relational Database Entity-Relationship Schema Overview across 15 Normalized Tables (editable source: `docs/diagrams/04_database_er_diagram.drawio`).*

| # | Table Name | Purpose & Key Columns |
| :-: | :--- | :--- |
| 1 | `roles` | Stores RBAC definitions (`admin`, `analyst`, `viewer`) and JSON permissions list. |
| 2 | `users` | Authenticated accounts (`username`, `email`, `password_hash` via bcrypt, `role`, `is_active`). |
| 3 | `sensors` | Registered monitoring sensors (`name`, `hostname`, `ip_address`, `sensor_type`, `environment`, `status`). |
| 4 | `collectors` | File collector state (`engine`, `log_format`, `source_path`, `last_offset`, `last_inode`, `events_ingested`, `parse_errors`, `last_error`). |
| 5 | `network_events` | Unified telemetry (`source_engine`, `event_type`, `event_timestamp`, 5-tuple, `severity`, `signature`, `community_id`, unique `event_hash`, `raw_event` JSON). |
| 6 | `alerts` | Unified security alerts (`title`, `source_engine`, `severity`, `status`, `confidence_score`, `model_version_id`, `alert_metadata`, `is_suppressed`, `is_demo`). |
| 7 | `alert_events` | Many-to-many evidence bridge linking `alerts.id` to supporting `network_events.id`. |
| 8 | `alert_status_history` | Immutable status change log (`old_status`, `new_status`, `username`, `comment`, `created_at`). |
| 9 | `analyst_notes` | Investigation notes authored by analysts on specific alerts. |
| 10 | `detection_rules_metadata` | Metadata catalog for Suricata SIDs, Zeek notices, and ML rules (`rule_sid`, `engine`, `enabled`). |
| 11 | `allowlist_rules` | Auditable suppression rules (`match_type`, `match_value`, `reason`, `created_by`, `is_active`). |
| 12 | `ml_model_versions` | Persisted ML model registry (`model_name`, `version`, `algorithm`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `metrics`). |
| 13 | `reports` | Audit history of generated reports (`report_type`, `format`, `filters`, `generated_by`, `generated_at`). |
| 14 | `audit_logs` | Chronological log of logins, triage actions, uploads, settings updates, and exports. |
| 15 | `system_settings` | Runtime configuration key-value store (`demo_mode`, `ml_enabled`, `correlation_window_seconds`, `retention_days`, paths). |

*Table 5.2: Summary of All 15 Relational Database Tables.*

## 5.6 REST API Design

All endpoints are served under `/api/v1` (with `/api/health` alias) and auto-documented via OpenAPI/Swagger at `/docs`.

| Method & Endpoint | Auth Role | Description |
| :--- | :--- | :--- |
| `GET /api/health`, `GET /api/v1/health` | Public | Returns service health, DB connectivity, `demo_mode`, and ML availability. |
| `POST /api/v1/auth/login` | Public | Validates username/password and issues HS256 JWT token. |
| `GET /api/v1/dashboard/summary` | Any Auth | Returns KPI totals, severity breakdown, sensor/collector health, and recent alerts. |
| `GET /api/v1/events`, `GET /api/v1/events/{id}` | Any Auth | Paginated, filtered normalized event search and full raw JSON inspection. |
| `GET /api/v1/connections`, `GET /api/v1/dns` | Any Auth | Dedicated views for Zeek/Suricata connection flows and DNS queries/answers. |
| `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}` | Any Auth | Filtered alert queue and alert detail with correlated evidence, history, and notes. |
| `PATCH /api/v1/alerts/{id}/status` | Admin / Analyst | Transitions alert status and appends `AlertStatusHistory` + `AuditLog`. |
| `POST /api/v1/alerts/{id}/notes` | Admin / Analyst | Appends an analyst investigation note. |
| `GET /api/v1/analytics/*` | Any Auth | Protocol distribution, top talkers, time-series buckets, and engine comparison. |
| `POST /api/v1/collectors/poll`, `/upload` | Admin / Analyst | Polls configured local paths incrementally or ingests uploaded log files. |
| `POST /api/v1/demo/ingest-sample` | Admin / Analyst | Safely injects sanitized Suricata and Zeek sample logs from `data/sample/`. |
| `GET /api/v1/ml/status`, `/anomalies`, `POST /toggle` | Any / Analyst+ | Inspects ML metrics/anomalies and toggles ML inference dynamically. |
| `POST /api/v1/reports/export` | Any Auth | Generates and downloads `json`, `csv`, or `pdf` reports with date filters. |
| `GET/PATCH /api/v1/settings`, `GET/POST /users` | Any / Admin | Manages platform settings, RBAC accounts, allowlists, and audit logs. |

*Table 5.3: Core REST API Endpoints (`/api/v1`) and Authorization Roles.*

## 5.7 SOC Dashboard UI/UX Design (13 Pages)

Inspired by Security Onion Console, Wazuh, and NetBox information architecture—but implemented from scratch with original React + Tailwind CSS components—the web dashboard exposes 13 functional views with zero dead links or placeholder buttons:

| # | Page / Route | Core Analytical Capabilities |
| :-: | :--- | :--- |
| 1 | **Login** (`/login`) | JWT login form, error handling, and quick reference for local demo roles. |
| 2 | **Overview** (`/`) | Date filters, "Load Demo Sample Logs" trigger, 4 KPI cards, timeline AreaChart, severity BarChart, Top Talkers, Protocol breakdown, recent alerts. |
| 3 | **Live Events** (`/events`) | Unified Suricata + Zeek search (`source_engine`, `event_type`, IP/Community ID search), pagination, and raw JSON inspection modal. |
| 4 | **Alerts** (`/alerts`) | Unified alert queue filterable by status, severity, engine, and search keyword. |
| 5 | **Alert Details** (`/alerts/:id`) | Correlated evidence accordion, ML z-score feature table, status triage form, analyst notes, and status history timeline. |
| 6 | **Connections** (`/connections`) | Tabular session view (`src`/`dest`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `service`). |
| 7 | **DNS Activity** (`/dns`) | Domain query monitor (`query`, `qtype`, `rcode`, `answers`, client/resolver IPs). |
| 8 | **Protocol Analytics** (`/analytics`) | Application protocol BarChart, transport PieChart, engine comparison, and top talkers summary. |
| 9 | **ML Detection** (`/ml`) | Enable/disable ML toggle, dataset scope disclaimer, Precision/Recall/F1/FPR cards, confusion matrix grid, and anomaly list. |
| 10 | **Reports** (`/reports`) | Date-filtered CSV, PDF, and JSON report generator plus generated report history table. |
| 11 | **Sensors & Collectors** (`/sensors`) | Sensor status table, collector offsets/parse errors, "Poll Configured Collectors" trigger, and file upload form. |
| 12 | **Settings** (`/settings`) | System parameters editor, allowlist/suppression CRUD with justification reason, and Admin RBAC user creation. |
| 13 | **Audit Logs** (`/audit-logs`) | Chronological table of logins, status updates, demo ingestion, uploads, and settings changes. |

*Table 5.4: SOC Dashboard Pages and Primary Analytical Capabilities.*

---

# 6. IMPLEMENTATION

## 6.1 Development Environment Setup (`D:`-Drive Isolation)

To enforce strict `D:`-drive isolation (`D:\Desktop\Intelligent-NIDS-Platform`), environment setup redirects `PIP_CACHE_DIR`, `npm_config_cache`, `TMP`, and `TEMP` into `.cache\` inside the project root, creates a Python `3.13.7` virtual environment at `backend\.venv`, installs pinned backend dependencies (`FastAPI 0.165.2`, `SQLAlchemy 2.1.10`, `Alembic 1.20.1`, `Scikit-learn 1.9.1`, `Pandas 3.1.2`, `NumPy 2.5.5`, `fpdf2 2.9.0`, `PyJWT 2.15.1`, `bcrypt 5.1.0`, `pytest 9.2.0`), applies Alembic migrations, trains the baseline Isolation Forest model, and builds the TypeScript + Vite frontend (`scripts/setup/setup_windows.ps1`).

## 6.2 Suricata & Zeek Parser Implementation

The snippet below from `backend/app/parsers/engine_parsers.py` demonstrates deterministic **Community ID v1** calculation and fault-tolerant **Zeek TSV + JSON** parsing:

```python
def compute_community_id(
    src_ip: str, src_port: Optional[int],
    dest_ip: str, dest_port: Optional[int],
    proto_str: str, seed: int = 0,
) -> str:
    """Computes Community ID v1 hash for 5-tuple network flow correlation."""
    proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "SCTP": 132}
    proto_num = proto_map.get(str(proto_str).upper(), 6)
    af = socket.AF_INET6 if (":" in src_ip or ":" in dest_ip) else socket.AF_INET
    src_bytes = socket.inet_pton(af, src_ip)
    dest_bytes = socket.inet_pton(af, dest_ip)
    p1 = int(src_port) if src_port is not None else 0
    p2 = int(dest_port) if dest_port is not None else 0
    if (src_bytes, p1) < (dest_bytes, p2):
        ip1, port1, ip2, port2 = src_bytes, p1, dest_bytes, p2
    else:
        ip1, port1, ip2, port2 = dest_bytes, p2, src_bytes, p1
    buf = bytearray()
    buf.extend(seed.to_bytes(2, "big") + ip1 + ip2)
    buf.extend(proto_num.to_bytes(1, "big") + (0).to_bytes(1, "big"))
    buf.extend(port1.to_bytes(2, "big") + port2.to_bytes(2, "big"))
    return f"1:{base64.b64encode(hashlib.sha1(buf).digest()).decode('ascii')}"
```

## 6.3 Rotation-Safe File Collector Implementation

In `backend/app/collectors/file_collector.py`, `FileCollectorService.read_incremental()` tracks both byte offset and a `_file_fingerprint()` combining `st_ino` with the SHA-1 hash of the first 256 bytes. If a log rotates or shrinks (`file_size < offset` or fingerprint mismatch), the collector resets its cursor to `0`, re-parses Zeek TSV headers if applicable, logs any malformed lines into `collectors.parse_errors` and `collectors.last_error`, and commits the updated offset safely.

## 6.4 Correlation Engine & ML Inference Implementation

In `backend/app/correlation/correlator.py`, `CorrelationEngine.process_event_for_alerts()` inspects primary alert events, checks `AllowlistRule` entries, searches within `±window_seconds` first by `community_id` (`0.95` confidence) and then by exact 5-tuple (`0.85` confidence), links all supporting `NetworkEvent` rows into `alert.events`, and records `correlation_evidence` inside `alert_metadata`.

In `backend/app/ml/inference.py`, `MLInferenceService.evaluate_event()` loads the serialized `isolation_forest.joblib`, `feature_scaler.joblib`, and `model_metadata.json`, passes a named `pandas.DataFrame` matching `FEATURE_ORDER`, and when `prediction == -1`, ranks features by $|(x_i - \mu_i) / \sigma_i|$ so analysts immediately see why a flow stood out (e.g., excessive `orig_bytes` or abnormal `duration`).

## 6.5 FastAPI Backend, RBAC Security & Reporting Implementation

`backend/app/core/security.py` hashes passwords using salted `bcrypt`, signs HS256 JWT tokens via `PyJWT`, and enforces endpoint authorization using `require_roles("admin")` and `require_roles("admin", "analyst")`. Report generation (`backend/app/reporting/report_service.py`) builds filtered KPIs, top talkers, engine comparisons, ML metrics, and recent alert tables, exporting either RFC 4180 CSV streams or formatted PDF reports via `fpdf2` using `XPos.LMARGIN` and `YPos.NEXT`.

## 6.6 React + TypeScript + Tailwind Frontend Implementation

The frontend (`frontend/src/`) uses React Router v6 protected routes (`App.tsx`), centralized JWT fetch handling with automatic `401` redirect (`services/api.ts`), reusable `SeverityBadge` and `StatusBadge` components, responsive Recharts `AreaChart`/`BarChart`/`PieChart` visualizations, and a persistent Demo Mode banner inside `DashboardLayout.tsx`.

---

# 7. RESULTS, TESTING, AND VALIDATION

## 7.1 Automated Unit and Integration Test Results

All automated backend unit tests (`backend/tests/test_parsers.py`, `backend/tests/test_api_and_correlation.py`) and file-collector integration tests (`tests/integration/test_file_collector_rotation.py`) were executed using Python `3.13.7` and `pytest 9.2.0` after final edits. **All 8 test cases passed (`8 passed in 25.85s`).**

| # | Test Case | Scope / Assertion Verified | Status |
| :-: | :--- | :--- | :---: |
| 1 | `test_community_id_symmetry` | Verifies forward and reverse 5-tuples yield identical `1:...` Community ID v1 hashes. | **PASSED** |
| 2 | `test_suricata_alert_parsing` | Parses Suricata `eve.json` alert, extracts signature/category, maps severity, computes Community ID. | **PASSED** |
| 3 | `test_suricata_malformed_json_does_not_crash` | Confirms invalid JSON returns explicit parse error without raising unhandled exceptions. | **PASSED** |
| 4 | `test_zeek_json_parsing` | Parses Zeek JSON `conn.log` with ISO-8601 timestamp and normalizes protocol/service fields. | **PASSED** |
| 5 | `test_zeek_tsv_parsing` | Parses Zeek `#separator`, `#fields`, `#types` ASCII header and typed TSV telemetry row. | **PASSED** |
| 6 | `test_file_collector_incremental_and_rotation` | Confirms byte-offset tailing, EOF idle behavior, and cursor reset on simulated log rotation. | **PASSED** |
| 7 | `test_sample_zeek_tsv_file_parses` | Ingests `tests/sample-data/conn_tsv.log` cleanly with zero parse errors. | **PASSED** |
| 8 | `test_health_auth_demo_ingest_correlation_and_reports` | End-to-end API test: `/api/health`, JWT login, sample Suricata+Zeek ingestion, duplicate skip, correlated alert evidence (`>=2` events), status update, analyst note, CSV & `%PDF` export. | **PASSED** |

*Table 7.1: Automated `pytest` Unit and Integration Test Suite Execution Results.*

## 7.2 Frontend Type-Check and Production Build Validation

Running `npm run lint` (`tsc --noEmit`) and `npm run build` (`tsc && vite build`) inside `D:\Desktop\Intelligent-NIDS-Platform\frontend` completed with **exit code `0`**, transforming `2,190` modules into `dist/index.html`, `dist/assets/index-Nl3MkCpp.css` (`18.65 kB`), and `dist/assets/index-Cv2qKk1A.js` (`675.61 kB`).

## 7.3 Live Stack Smoke Test, Ubuntu Sensor Integration, and PostgreSQL 16 Validation

After deploying **Ubuntu 24.04 LTS (`Ubuntu-NIDS`)** strictly onto `D:\Desktop\Intelligent-NIDS-Platform\.tools\ubuntu-wsl\ext4.vhdx`, **Suricata 7.0.3**, **Zeek 9.0.2**, and **PostgreSQL 16.15** were verified alongside the Windows-hosted FastAPI (`:8000`) and React (`:5173`) stack:

| Check / Endpoint | Observed Output |
| :--- | :--- |
| `alembic upgrade head` (PostgreSQL 16) | `Context impl PostgresqlImpl` -> `Running upgrade -> 0001_initial_schema` |
| `suricata -V` & `zeek --version` | `Suricata version 7.0.3 RELEASE` / `zeek version 9.0.2` / `psql 16.15` |
| Controlled localhost PCAP -> Suricata & Zeek | Generated real `eve.json` (`10` lines) + Zeek `conn.log` (`3`) & `http.log` (`2`) with `community_id` |
| `POST /api/v1/collectors/poll` (PostgreSQL 16) | `collectors_polled: 7`, `events_inserted: 15`, `alerts_created: 2`, `ml_alerts_created: 2`, `parse_errors: 0` |
| `GET http://127.0.0.1:8000/api/health` | `{"status":"healthy","database":"connected","demo_mode":true,"ml_model_available":true,"version":"1.0.0"}` |
| `POST /api/v1/demo/ingest-sample` (Demo Mode) | `events_inserted: 24`, `duplicates_skipped: 0`, `alerts_created: 7`, `ml_alerts_created: 2`, `errors: []` |

*Table 7.2: Live Stack End-to-End Smoke Test, PostgreSQL 16 Migration, and Real Sensor Ingestion Summary.*

## 7.4 ML Evaluation Metrics and Confusion Matrix Analysis

Running `ml/training/train_isolation_forest.py` evaluated the Isolation Forest baseline (`n_estimators=150`, `contamination=0.02`) using `924` normal-only training samples and `396` stratified held-out test samples (`360` normal, `36` anomalous) under `synthetic_baseline_calibration` (clearly distinguished from live campus network traffic).

| Evaluation Metric | Observed Value | Confusion Matrix Cell | Count |
| :--- | :---: | :--- | :---: |
| **Precision** | `0.8421` | **True Negatives (TN)** | `354` |
| **Recall** | `0.8889` | **False Positives (FP)** | `6` |
| **F1-Score** | `0.8649` | **False Negatives (FN)** | `4` |
| **False Positive Rate (FPR)** | `0.0167` (`1.67%`) | **True Positives (TP)** | `32` |

*Table 7.3: ML Baseline Evaluation Metrics and Confusion Matrix Breakdown.*

![ML Evaluation Charts](report_assets/06_ml_evaluation_charts.png)  
*Figure 6: Held-Out Test Split Confusion Matrix and Evaluation Metrics (`Precision`, `Recall`, `F1-Score`, `FPR`) for the Isolation Forest Baseline.*

## 7.5 Live Application and API Evidence

Figures 7 through 13 show actual captures from the running SentinelNIDS frontend (`http://127.0.0.1:5173`) and FastAPI backend (`http://127.0.0.1:8000`) backed by PostgreSQL 16 and real Suricata `7.0.3` / Zeek `9.0.2` ingestion on `D:\Desktop\Intelligent-NIDS-Platform`.

![Live SOC Login Screen](report_assets/07_ui_login.png)  
*Figure 7: Live SentinelNIDS SOC Authentication Interface captured from the running React + TypeScript Frontend (`http://127.0.0.1:5173/login`).*

![Live FastAPI Swagger UI](report_assets/08_swagger_api.png)  
*Figure 8: Live FastAPI Interactive OpenAPI/Swagger Endpoint Documentation served at `http://127.0.0.1:8000/docs`.*

![Live Overview Dashboard](report_assets/09_ui_overview.png)  
*Figure 9: Live Security Operations Overview Dashboard displaying KPIs, timeline chart, severity breakdown, top talkers, and recent alerts.*

![Live Alerts Queue](report_assets/10_ui_alerts.png)  
*Figure 10: Live Unified Alert Management Queue combining Suricata, Correlated, and ML anomaly alerts.*

![Live Alert Detail View](report_assets/11_ui_alert_detail.png)  
*Figure 11: Live Alert Investigation View showing Community ID correlation (`95%`) and linked Suricata + Zeek evidence.*

![Live ML Detection View](report_assets/12_ui_ml_detection.png)  
*Figure 12: Live Machine Learning Anomaly Detection View with held-out metrics, confusion matrix, and z-score feature explanations.*

![Live Sensors and Collectors View](report_assets/13_ui_sensors.png)  
*Figure 13: Live Sensors & Log Collectors View showing healthy Suricata `7.0.3` and Zeek `9.0.2` ingestion into PostgreSQL `16.15`.*

---

# 8. ADVANTAGES, LIMITATIONS, AND FUTURE SCOPE

## 8.1 Advantages of the Proposed System
1. **Unified Multi-Engine Visibility:** Combines Suricata signature alerts and Zeek protocol telemetry (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) in one searchable schema linked via Community ID v1.
2. **Explainable ML Assistance:** Replaces opaque black-box ML alerts with ranked z-score feature deviations and toggleable inference.
3. **Zero-Ubuntu `D:`-Drive Portability:** Runs completely on a standard Windows 11 laptop without consuming `C:` space or requiring a heavy Linux VM.
4. **Full Auditability & Reporting:** Tracks analyst status changes, notes, allowlist justifications, system audit logs, and generates timestamped CSV/PDF reports.

## 8.2 Project Scope and Honest Limitations
1. **Monitoring Only (No Automated Blocking):** Initial release performs passive detection, correlation, and triage without automated firewall blocking.
2. **External Sensor Dependency for Live Wire Capture:** Zeek does not run natively on Windows; live wire packet capture requires connecting an authorized Linux/WSL2 Suricata+Zeek sensor writing to `data/imports/` or uploading exported logs.
3. **Encrypted Traffic Metadata:** Modern TLS 1.3 traffic exposes handshake metadata (SNI, cipher suite, flow volume/duration) rather than decrypted payload contents.
4. **Benchmark Scope:** Baseline ML evaluation metrics reflect controlled benchmark splits (`synthetic_baseline_calibration` or offline UNSW-NB15 splits) and will vary under live production traffic distributions.

## 8.3 Future Scope
- **Real-Time WebSocket / SSE Streaming:** Push newly tailed alerts instantaneously to active SOC browser tabs without polling.
- **Portable PostgreSQL & Multi-Sensor Grid:** Deploy dedicated Linux sensor appliances on authorized lab VLANs streaming logs into a central PostgreSQL 16 + TimescaleDB cluster.
- **Supervised Multi-Class Classification:** Complement Isolation Forest with a calibrated Random Forest / LightGBM classifier trained on verified UNSW-NB15 / CIC-IDS2017 attack categories.
- **Authorized Dry-Run Prevention Workflow:** Introduce an explicitly gated, human-approved firewall action queue with dry-run simulation and automatic rollback timers.

---

# 9. CONCLUSION

This project successfully designed, implemented, and validated **SentinelNIDS**, an integrated defensive **Intelligent Network Intrusion Detection and Security Monitoring Platform** unifying **Suricata**, **Zeek**, **Python (FastAPI)**, **Scikit-learn**, and **React + TypeScript**. By normalizing heterogeneous `eve.json` and Zeek JSON/TSV logs with Community ID v1, applying conservative time-window correlation, surfacing explainable Isolation Forest z-score anomalies, and providing a 13-view SOC triage dashboard with CSV/PDF reporting, the platform bridges the gap between isolated command-line security engines and resource-heavy enterprise SIEMs. All unit, integration, frontend build, ML evaluation, and live smoke tests passed strictly within `D:\Desktop\Intelligent-NIDS-Platform`.

---

# 10. REFERENCES

1. **Open Information Security Foundation (OISF)**, *"Suricata User Guide — EVE JSON Output Format (v8.0.8),"* 2026. [Online]. Available: https://docs.suricata.io/ and https://github.com/OISF/suricata
2. **The Zeek Project**, *"Zeek Network Security Monitor Documentation & Logging Framework (v9.0.2),"* 2026. [Online]. Available: https://docs.zeek.org/ and https://github.com/zeek/zeek
3. **Corelight / Community ID Spec**, *"Community ID Flow Hashing Specification v1,"* [Online]. Available: https://github.com/corelight/community-id-spec
4. **Wazuh Inc.**, *"Wazuh Open Source Security Platform (v4.14.11) Architecture Reference,"* 2026. [Online]. Available: https://github.com/wazuh/wazuh
5. **Security Onion Solutions**, *"Security Onion Console & NSM Architecture Reference (v3.4.0),"* 2026. [Online]. Available: https://github.com/Security-Onion-Solutions/securityonion
6. **F. T. Liu, K. M. Ting, and Z.-H. Zhou**, *"Isolation Forest,"* in *Proc. 8th IEEE International Conference on Data Mining (ICDM)*, Pisa, Italy, 2008, pp. 413–422.
7. **N. Moustafa and J. Slay**, *"UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems,"* in *Proc. Military Communications and Information Systems Conference (MilCIS)*, IEEE, 2015, pp. 1–6.
8. **I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani**, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,"* in *Proc. ICISSP*, 2018, pp. 108–116.
9. **F. Pedregosa et al.**, *"Scikit-learn: Machine Learning in Python,"* *Journal of Machine Learning Research*, vol. 12, pp. 2825–2830, 2011.
10. **S. Ramírez**, *"FastAPI Modern Python Web Framework Documentation,"* [Online]. Available: https://fastapi.tiangolo.com/

---

# 11. PLAGIARISM REPORT

*(Attach official university similarity/plagiarism check certificate here before final submission.)*
