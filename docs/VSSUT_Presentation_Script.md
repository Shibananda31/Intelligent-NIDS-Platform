# VSSUT Burla B.Tech Seminar & Viva Speaker Script — SentinelNIDS

**Project Title:** Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning  
**Presenter:** Shibananda Bhotora (Regd. No. `2302080031`, Branch: Information Technology)  
**Supervisor:** Dr. Santi Kumari Behera (Assistant Professor, Dept. of CSE, VSSUT Burla)  
**Companion Slide Deck:** [VSSUT_Presentation.md](VSSUT_Presentation.md) (13 Slides | Target Delivery Time: **~11–12 Minutes**)

---

## Pacing & Delivery Plan

| Slides | Section | Target Time | Visual Focus |
| :-: | :--- | :-: | :--- |
| **1** | Title Slide | 0:30 | VSSUT Crest & Project Title |
| **2** | Introduction | 0:55 | Figure 1 (Real Working Hybrid Topology) |
| **3** | Motivation | 0:50 | Figure 2 (Live Overview Dashboard) |
| **4** | Research Objectives | 0:55 | Figure 3 (Live Swagger OpenAPI 3.1) |
| **5** | Literature Survey | 1:05 | Comparison Table (Existing Tools vs. SentinelNIDS) |
| **6** | Proposed Approach — Architecture & DB | 1:15 | Figure 4 (Architecture) & Figure 5 (ER Schema) |
| **7** | Proposed Approach — Workflow & Correlation | 1:10 | Figure 6 (9-Stage Workflow) & Figure 7 (Sequence) |
| **8** | Proposed Approach — Feeds, PCAP & Explainable ML | 1:15 | Figure 8 (ML Pipeline) & Figure 9A/9B (Sensors/PCAP UI) |
| **9** | Experimental Results — System, Feeds & PCAP | 1:05 | Validation Table & Figure 10 (Live Events UI) |
| **10** | Experimental Results — ML Metrics & Triage | 1:10 | Figure 11 (ML Charts) & Figures 12–14 (Live Alerts/Z-Scores) |
| **11** | Conclusions | 0:45 | Summary of Contributions |
| **12** | Future Scope | 0:40 | 5-Point Engineering Roadmap |
| **13** | References & Figure Index | 0:25 | IEEE Bibliography & Thank You |

---

## Slide-by-Slide Spoken Script

### Slide 1 — Title Slide *(0:00 – 0:30)*
> *[Cue: Stand confidently, make eye contact with the panel, and nod politely.]*

**Say:**
> "Good morning/afternoon respected Head of Department, faculty members, and my project supervisor, **Dr. Santi Kumari Behera**. I am **Shibananda Bhotora**, Registration Number **2302080031**, from the Department of Information Technology at VSSUT Burla.  
> Today I am presenting our final-year B.Tech project titled: ***Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning*** — named **SentinelNIDS**."

---

### Slide 2 — INTRODUCTION *(0:30 – 1:25)*
> *[Cue: Point to Figure 1 (`fig_real_working_topology.png`) showing Zone A `Ubuntu-NIDS` on the left and Zone B Windows 11 FastAPI + React on the right.]*

**Say:**
> "To begin with the **Introduction**: Campus and enterprise networks continuously experience port scans, credential brute-forcing, DNS tunneling, and malicious command-and-control traffic that perimeter firewalls cannot inspect deeply because they operate primarily on IP/port rules.  
> In defensive security monitoring, two open-source engines lead the industry and complement each other directly:
> First, **Suricata 7.0.3**, a multi-threaded signature-based IDS that answers: *'Which known attack signature triggered?'*  
> Second, **Zeek 9.0.2**, a passive Network Security Monitoring framework that answers: *'What actually happened across the entire connection, DNS query, HTTP transaction, or TLS handshake?'*  
> Our project, **SentinelNIDS**, integrates both engines cleanly inside a dedicated **Ubuntu-NIDS WSL2** runtime on the `D:` drive, streaming real telemetry into **PostgreSQL 16**, a **Python FastAPI** correlation and **Scikit-learn Isolation Forest** backend, and a **13-page React + TypeScript SOC dashboard**, as illustrated here in **Figure 1**."

---

### Slide 3 — MOTIVATION *(1:25 – 2:15)*
> *[Cue: Point to Figure 2 (`live_ui_overview.png`), highlighting the green `LIVE SENSOR MODE` banner, `918` live events, and zero demo fixtures.]*

**Say:**
> "Next, what **motivated** this project? Examining real academic labs and small security operations reveals five practical gaps:
> 1. **Log Silos:** Running Suricata and Zeek individually leaves analysts manually grepping separate `eve.json` and TSV/JSON logs without unified search.
> 2. **Heavy SIEM Requirements:** Enterprise distributions like Security Onion or full Elastic/Wazuh clusters typically require 16 to 32 GB of RAM on dedicated Linux servers, making them impractical on student laptops.
> 3. **Static Rules & Safe Lab Testing:** Default installations ship only minimal test rules and lack an easy, safe offline PCAP replay mechanism for classroom or viva evaluation.
> 4. **Black-Box ML Alerts:** Many research prototypes output binary `0/1` anomaly predictions without telling the analyst *why* a flow looked suspicious.
> 5. **Strict Windows `D:`-Drive Portability:** Notice in **Figure 2** our live running dashboard operating in green **LIVE SENSOR MODE** with `918` real captured events and `0` demo fixtures — running smoothly on a standard Windows 11 laptop without expanding the `C:` drive."

---

### Slide 4 — RESEARCH OBJECTIVES *(2:15 – 3:10)*
> *[Cue: Point to Figure 3 (`live_swagger_api.png`) showing the FastAPI OpenAPI endpoints.]*

**Say:**
> "Our **Primary Objective** is to design, implement, and validate a unified, strictly defensive NIDS platform bridging Suricata, Zeek, conservative correlation, and explainable ML within one cohesive web application.  
> Specifically, we established six technical objectives:
> 1. **Dual-Engine & Dual-Format Ingestion:** Parse Suricata `eve.json` and Zeek logs in both JSON and `#fields`/`#types` ASCII TSV formats using rotation-safe byte-offset tailing.
> 2. **Normalized Relational Persistence:** Maintain a 15-table **PostgreSQL 16** schema via SQLAlchemy and Alembic with deterministic SHA-256 duplicate suppression.
> 3. **Conservative Correlation:** Link Suricata alerts with Zeek session logs within a 60-second window using standard **Community ID v1** (`0.95` confidence) or exact 5-tuple matching (`0.85`).
> 4. **Explainable ML Baseline:** Train a leakage-free **Isolation Forest** model surfacing Top-3 standardized Z-score deviations instead of unexplainable black-box predictions.
> 5. **Live Threat Feeds & PCAP Replay:** Integrate automated **ET Open** and **Abuse.ch** feeds (`1,152` active signatures) plus safe offline `.pcap` replay.
> 6. **Full-Stack SOC Console:** Expose all telemetry over documented **FastAPI OpenAPI endpoints** (**Figure 3**) with JWT RBAC and filtered CSV/PDF reporting."

---

### Slide 5 — LITERATURE SURVEY *(3:10 – 4:15)*
> *[Cue: Walk across the Comparative Analysis table from left to right, finishing on the right-hand `Proposed SentinelNIDS` column.]*

**Say:**
> "In our **Literature Survey**, we analyzed existing tools and foundational academic research:
> - **OISF Suricata** provides high-speed EVE JSON alerting, and **Zeek** produces rich session telemetry (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`), yet neither provides built-in multi-engine alert triage out of the box.
> - **Wazuh** and **Security Onion** demonstrate enterprise SOC case workflows—studied purely for architectural inspiration with zero source code copied—but demand heavy Linux cluster infrastructure.
> - On the ML side, **Liu, Ting, and Zhou (IEEE ICDM 2008)** introduced **Isolation Forest**, ideal for one-class anomaly detection trained only on normal traffic. Meanwhile, benchmark studies on **UNSW-NB15 (2015)** and **CIC-IDS2017 (2018)** show that scalers fit prior to train/test splitting introduce data leakage and inflate false positives in deployment.
>  
> As summarized in the comparison table, **SentinelNIDS** closes these exact gaps by uniting **1,152 real threat rules**, **JSON + TSV Zeek ingestion**, **Community ID correlation**, **Z-score explainable ML**, and **lightweight Windows + WSL2 portability** in one system."

---

### Slide 6 — PROPOSED APPROACH: System Architecture & Database *(4:15 – 5:30)*
> *[Cue: Point first to Figure 4 (`fig_live_architecture.png`) top-to-bottom, then Figure 5 (`04_database_er_diagram.png`) on the right.]*

**Say:**
> "Moving to our **Proposed Approach**, **Figure 4** presents the end-to-end **System Architecture** across six clean layers:
> - **At the top**, live traffic on `eth0` or uploaded offline PCAPs enter **Suricata 7.0.3** (loaded with `1,152` compiled rules) and **Zeek 9.0.2** inside `Ubuntu-NIDS`.
> - **In the ingestion and normalization layer**, `FileCollectorService` and strict parsers validate `eve.json` and Zeek logs, compute standard **Community ID v1** (`SHA-1` of the canonical 5-tuple), and compute a **SHA-256** hash so repeated polls never create duplicate database rows.
> - **In the intelligence layer**, normalized records branch into two transparent engines: our **Conservative Correlation Engine** on the left, and our **Explainable Isolation Forest ML Engine** on the right.
> - **At the bottom (**Figure 5**)**, all data persists across a **15-table normalized PostgreSQL 16 ER schema**—covering `sensors`, `collectors`, `network_events`, `alerts`, `alert_events`, `alert_notes`, `alert_status_history`, `allowlist_rules`, `detection_rules_metadata`, `ml_model_runs`, `users`, and `audit_logs`—served securely to React."

---

### Slide 7 — PROPOSED APPROACH: Workflow, Collectors & Community ID Correlation *(5:30 – 6:40)*
> *[Cue: Trace Stages 1 to 9 along Figure 6 (`fig_end_to_end_workflow.png`), then briefly indicate Figure 7 (`05_sequence_alert_triage.png`).]*

**Say:**
> "**Figure 6** illustrates our **9-stage live workflow** from packet capture to executive reporting:
> In **Stages 1 through 5**, live capture or PCAP replay meets freshly synced threat feeds; the incremental collector tracks byte offsets and inode changes so log rotations never drop packets; and parsers normalize every event into PostgreSQL with Community ID v1.
> In **Stage 6**, rather than guessing, our Correlation Engine checks a **60-second window**: if a Suricata alert and a Zeek session share an identical **Community ID**, it links them at **`0.95` confidence** (or **`0.85`** on exact 5-tuple match), checks auditable **allowlist rules** to suppress known-benign maintenance traffic, and records every linked event inside `alert_events`.
> Finally, **Stages 7 to 9** and **Figure 7** show how analysts investigate anomalies, change triage statuses (`New` → `Investigating` → `Resolved`), add notes, and generate timestamped CSV/PDF reports under role-based audit logging."

---

### Slide 8 — PROPOSED APPROACH: Live Threat Feeds, PCAP Replay & Explainable ML *(6:40 – 7:55)*
> *[Cue: Point to Figure 8 (`03_correlation_and_ml_pipeline.png`) for the ML math, and Figures 9A & 9B (`live_ui_sensors_live.png`, `live_ui_sensors_pcap.png`) for the live Sensors console.]*

**Say:**
> "Three practical capabilities elevate SentinelNIDS from a static prototype into a working security lab:
> First, shown in **Figure 9A**, `ThreatFeedService` automatically pulls live community signatures from **Proofpoint Emerging Threats Open** (`Scan`, `DNS`, `ICMP`, and `Web Server` rules) plus **Abuse.ch SSLBL JA3 Fingerprints** and **Feodo Tracker C2 IPs**—compiling **1,152 active signatures** and reloading live Suricata with a single button click (**Restart Live Sensors**).
> Second, shown in **Figure 9B**, our **PCAP Replay Pipeline** allows safe offline upload of `.pcap` captures (from Wireshark SampleCaptures, NETRESEC, or lab captures), executing `suricata -r` and `zeek -Cr` inside `Ubuntu-NIDS` without touching any external network.
> Third, shown in **Figure 8**, our **Scikit-learn Isolation Forest** (`n_estimators=150`, `contamination=0.02`) extracts 8 numeric connection features (`duration`, byte/packet counts, ports, protocol code) scaled via a `StandardScaler` fit *exclusively* on normal baseline flows. Whenever an anomaly (`predict == -1`) occurs, we compute standardized **Z-scores** (`z = (value - mean) / std`) and present the top 3 deviating features transparently."

---

### Slide 9 — EXPERIMENTAL RESULTS: System Verification, Feeds & PCAP Replay *(7:55 – 9:00)*
> *[Cue: Highlight the key green `PASSED` rows in the verification table and point to Figure 10 (`live_ui_events.png`).]*

**Say:**
> "Turning to **Experimental Results**, every component was verified live after final edits strictly on the `D:` drive:
> - **Automated Backend Tests:** All **8 out of 8 `pytest` unit and integration tests** passed in **7.68 seconds**, verifying Community ID symmetry, EVE JSON and Zeek JSON/TSV parsing, rotation-safe tailing, correlation evidence linking, and valid PDF/CSV export.
> - **Frontend Build:** TypeScript type-checking and Vite production build succeeded with **exit code `0`** across **2,190 modules**.
> - **Live Sensors & Feeds:** PostgreSQL `16.15` migrated cleanly; **1,152 threat signatures** loaded into live `Suricata 7.0.3` with **zero rule parse failures**; and both Suricata and Zeek remained online capturing live host traffic (**918 live events** in **Figure 10** with `0` demo fixtures).
> - **Verified PCAP Replay:** Uploading our controlled `lab_sample.pcap` through `POST /api/v1/pcap/replay` extracted `7` Suricata events and `3` Zeek events, inserted `10` normalized rows with **`0` parse errors**, and generated `2` ML anomaly indicators."

---

### Slide 10 — EXPERIMENTAL RESULTS: ML Evaluation & Live SOC Triage *(9:00 – 10:10)*
> *[Cue: Point sequentially across Figures 11 (`06_ml_evaluation_charts.png`), 12 (`live_ui_alerts.png`), 13 (`live_ui_alert_detail.png`), and 14 (`live_ui_ml_detection.png`).]*

**Say:**
> "On the quantitative machine learning evaluation in **Figure 11**, we trained our Isolation Forest on `924` benign flows and evaluated it on `396` stratified held-out flows (`360` normal, `36` anomalous):
> - It achieved **Precision = `0.8421` (`84.21%`)**, **Recall = `0.8889` (`88.89%`)**, **F1-Score = `0.8649`**, and a low **False Positive Rate of `1.67%`** — with `354` True Negatives, `32` True Positives, only `6` False Positives, and `4` False Negatives.
> - More importantly, **Figures 12, 13, and 14** prove this pipeline in live operation: Figure 12 shows the **Unified Alerts Queue** filtering live traffic; Figure 13 shows an actual **Alert Detail** view exposing exact Z-score reasons—such as `src_port=133 (-5.79σ)` and `orig_bytes=0 (-2.13σ)`—right next to triage controls; and Figure 14 shows the **ML Detection Console** with live one-click inference toggle."

---

### Slide 11 — CONCLUSIONS *(10:10 – 10:55)*
**Say:**
> "In **Conclusion**, this project successfully engineered and validated **SentinelNIDS**, a unified, strictly defensive Network Intrusion Detection and Security Monitoring Platform combining **Suricata 7.0.3**, **Zeek 9.0.2**, **PostgreSQL 16.15**, **FastAPI**, **Scikit-learn**, and **React**.  
> By uniting signature alerting with rich Zeek metadata via **Community ID v1**, keeping rules fresh via **1,152 ET Open & Abuse.ch signatures**, enabling safe **PCAP Replay**, and pairing Isolation Forest anomaly scoring with clear **Z-score explanations**, the platform bridges the gap between fragmented CLI tools and heavy enterprise SIEMs while running reproducibly inside a single `D:`-drive workspace."

---

### Slide 12 — FUTURE SCOPE *(10:55 – 11:35)*
**Say:**
> "Looking ahead, five natural extensions form our **Future Scope**:
> 1. **Real-Time WebSocket / SSE Streaming:** Replace periodic frontend polling with sub-second push alerts to SOC analyst browsers.
> 2. **Distributed VLAN Sensor Grid:** Deploy dedicated headless Linux Suricata + Zeek probes across mirrored campus switches feeding a central PostgreSQL + TimescaleDB cluster.
> 3. **Supervised Multi-Class Classification:** Pair our unsupervised Isolation Forest with calibrated **LightGBM / Random Forest** classifiers trained on UNSW-NB15 and CIC-IDS2017 attack families.
> 4. **Extended JA3/JA4 TLS Analytics:** Deepen encrypted traffic profiling using Abuse.ch SSLBL fingerprints.
> 5. **Dry-Run Approved Prevention:** Add an explicitly RBAC-gated firewall rule preview queue with human approval and automatic rollback timers."

---

### Slide 13 — REFERENCES & FIGURE INDEX *(11:35 – 12:00)*
**Say:**
> "Here are our primary **References** spanning OISF Suricata, The Zeek Project, Corelight Community ID v1, Proofpoint ET Open & Abuse.ch threat feeds, Wazuh/Security Onion architectural references, Isolation Forest (Liu et al., 2008), UNSW-NB15, CIC-IDS2017, Scikit-learn, and FastAPI — along with a complete **Slide-to-Figure Index** mapping every diagram and live website capture in the deck.  
> Thank you for your time and attention. I would now be glad to demonstrate the live system or answer any questions from the panel."

---

## Viva / Examiner Q&A Preparation (Quick Answers)

1. **Q: Why use *both* Suricata and Zeek instead of just one?**  
   **A:** Suricata is a fast signature IDS that detects known malicious patterns (`1,152` ET Open/Abuse.ch/custom rules), whereas Zeek logs full protocol context (`conn`, `dns`, `http`, `ssl`, `notice`, `weird`) even for benign or novel sessions. Using both together with **Community ID v1** gives complete alert + session context without manual log grepping.
2. **Q: How do Suricata alerts link accurately to Zeek logs?**  
   **A:** Both engines normalize 5-tuples `(src_ip, dst_ip, src_port, dst_port, proto)` using the symmetric **Community ID v1** `SHA-1` specification (`1:...`), validated by `test_community_id_symmetry`. Our `CorrelationEngine` links matching events within a 60-second window at `0.95` confidence (`0.85` on raw 5-tuple match).
3. **Q: Why did you choose Isolation Forest, and how do you avoid data leakage?**  
   **A:** Isolation Forest is unsupervised/one-class and trains strictly on normal baseline flows (`924` benign records), enabling detection of statistical outliers without needing labeled zero-day attack samples. We fit `StandardScaler` *only* on the benign training split (never on test data) and output Top-3 **Z-score** explanations (`z = (x - μ) / σ`) so analysts know *why* a flow was flagged.
4. **Q: Is your dashboard showing static sample data or real traffic?**  
   **A:** Currently it runs in **Live Sensor Mode (`DEMO_MODE=false`)**. Inside `Ubuntu-NIDS` (`D:` drive), live `Suricata 7.0.3` and `Zeek 9.0.2` inspect `eth0` continuously, and analysts can also safely evaluate `.pcap` files offline through our **PCAP Replay Pipeline** (`POST /api/v1/pcap/replay`).
5. **Q: Why does SentinelNIDS avoid auto-blocking IPs directly?**  
   **A:** By design, automated blocking on unverified anomaly scores risks self-DoS on critical campus servers or gateways. SentinelNIDS maintains strict defensive monitoring ethics: surface high-evidence alerts, support allowlist suppression, preserve full audit trails, and reserve blocking for human-reviewed workflows in future work.
