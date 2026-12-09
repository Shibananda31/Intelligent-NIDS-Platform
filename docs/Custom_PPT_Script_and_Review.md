# Custom Presentation Script & Slide Review (Aligned with Your PPT Text & Images)

*(Note: Slide 1 ignored per instruction — script covers Slide 2 through Slide 14 `THANK YOU`.)*

---

## Slide-by-Slide Spoken Script (Approx. 10–11 Minutes)

### Slide 2 — Outline *(~0:20)*
> **Say:**  
> "Good morning respected faculty members and my project supervisor. Today I am presenting our project on an **Intelligent Network Intrusion Detection and Security Monitoring Platform (SentinelNIDS)**.  
> As shown in our **Outline**, I will cover the Introduction, Motivation, Project Objectives, Literature Survey, System Architecture, System Workflow, Experimental Results, Conclusions, Future Scope, and References."

---

### Slide 3 — INTRODUCTION *(~0:50)*
*(Image cue: Point to the 3-stage pipeline graphic showing `NETWORK TRAFFIC (MIRRORED)` entering `Windows 11 -> Ubuntu-NIDS (WSL2) [Suricata 7.0.3 + Zeek 9.0.2]` → `FastAPI Backend + PostgreSQL 16` → `React SOC Dashboard`.)*

> **Say:**  
> "Starting with the **Introduction**: Campus and enterprise networks constantly face threats such as port scans, brute-force logins, DNS tunneling, and suspicious TLS connections. A standard perimeter firewall only checks basic IP addresses and ports—it cannot see what happens *inside* an active network session.  
> To solve this, our platform combines two industry-standard open-source tools inside **Ubuntu-NIDS on WSL2**, as shown in the diagram on your screen:  
> - **Suricata 7.0.3** acts like an **alarm system**—it matches traffic against known attack signatures and tells us *which attack rule triggered*.  
> - **Zeek 9.0.2** acts like a **CCTV recorder**—it logs complete session metadata across connections, DNS, HTTP, and SSL/TLS so we know *everything that happened during the session*.  
>  
> Looking left-to-right in the figure, mirrored network traffic enters **Ubuntu-NIDS** on Windows 11, passes into our **Python FastAPI Backend and PostgreSQL 16** database alongside **Machine Learning**, and renders in a **React SOC Dashboard**. Importantly, this platform is **strictly defensive**—it monitors, correlates, and explains alerts without doing any automated blocking or offensive actions."

---

### Slide 4 — MOTIVATION *(~0:45)*
> **Say:**  
> "Why did we build this platform? Six practical problems **motivated** our work:  
> 1. **Scattered Logs:** Suricata and Zeek write logs in different folders and formats (`eve.json` vs TSV/JSON), forcing analysts to match events manually, which is slow and error-prone.  
> 2. **Heavy Hardware Requirements:** Enterprise tools like Security Onion and Wazuh typically need dedicated Linux servers with 16 to 32 GB of RAM—which students and small labs do not have.  
> 3. **Aging Rules:** Static test rules quickly become outdated and fail to catch modern threats unless feeds update automatically.  
> 4. **Safe Practice Environment:** Students need a safe way to test attacks using saved **PCAP** capture files instead of generating live attack traffic on a real network.  
> 5. **Black-Box Machine Learning:** Plain ML alerts that only say *'abnormal'* without any explanation are not trusted by security analysts.  
> 6. **Reproducibility:** The setup should run identically on a standard Windows laptop.  
>  
> Our aim is one lightweight, repeatable, explainable system that solves all six challenges together."

---

### Slide 5 — PROJECT OBJECTIVES *(~0:45)*
> **Say:**  
> "Our **main goal** is to build a lightweight, safe system that detects network threats across multiple engines and clearly explains every alert. Specifically, we defined six objectives:  
> 1. **Collect logs automatically** from both Suricata and Zeek without losing lines during file rotation.  
> 2. **Store normalized events** cleanly in a **15-table PostgreSQL database**, removing duplicate records automatically.  
> 3. **Connect alerts to sessions** by matching Suricata alerts with the exact Zeek connection within a **60-second window**.  
> 4. **Explain anomalies with ML** by scoring unusual flows and highlighting *which specific network features* deviated from normal traffic.  
> 5. **Update threats and replay PCAPs** by automatically downloading **1,152 community threat rules** and allowing safe offline `.pcap` replay.  
> 6. **Build a full SOC dashboard** featuring **13 pages**, role-based login (**Admin, Analyst, Viewer**), and **CSV, JSON, and PDF** exports."

---

### Slide 6 — LITERATURE SURVEY *(~1:00)*
*(Image/Table cue: Walk briefly down the 6 rows of the Literature Survey table.)*

> **Say:**  
> "In our **Literature Survey**, we reviewed six relevant studies that guided our design choices:  
> 1. **Wang & Avrianto (2025)** combined **Suricata with Isolation Forest**, showing that pairing rules with unsupervised anomaly detection reduces false positives—directly supporting our hybrid IDS approach.  
> 2. **Blinov & Svatovskiy (2024)** integrated **Suricata with Machine Learning** and achieved roughly **3× fewer alerts**, demonstrating effective alert noise reduction.  
> 3. **Raharjo & Salman (2023)** showed that blindly loading too many **IoC rules** in Suricata can degrade accuracy, motivating our curated, categorized ruleset rather than bloated feeds.  
> 4. **Asad et al. (2023)** studied **signature evolution** and proved older rules miss newer threats, justifying automated feed synchronization.  
> 5. **Layeghy & Portmann (2022)** evaluated **ML explainability (SHAP)** and emphasized careful validation—motivating our transparent feature-level explanations alongside conservative testing.  
> 6. **Sarhan et al. (2020)** standardized **NetFlow feature sets**, supporting our use of clean flow-level features for ML scoring."

---

### Slide 7 — SYSTEM ARCHITECTURE *(~1:00)*
*(Image cue: Trace the `System Architecture` flowchart from top to bottom as you explain each layer.)*

> **Say:**  
> "Turning to the **System Architecture** shown in the diagram: everything runs cleanly on a single Windows 11 laptop using WSL2.  
> - **At the top**, authorized network traffic feeds into **Suricata IDS** (checking packets and rules to write `eve.json`) and **Zeek NSM** (recording rich protocol metadata into Zeek logs).  
> - **In the middle layer**, our Python **Log Collector** safely tails those raw lines—alongside a **Demo Data Injector** path shown in the architecture for standalone evaluation payloads—and passes them into **Parsing & Normalization**.  
> - During normalization, every event gets two key identifiers: a **Community ID** (a standardized ID shared across both Suricata and Zeek for the same connection) and a **SHA-256 hash** to eliminate duplicates.  
> - **Below normalization**, data splits into our dual analytical brain: the **Correlation Engine** links Suricata alerts with Zeek sessions, while the **ML Anomaly Engine** scores numerical flow features for unusual behavior.  
> - **Finally**, correlated alerts and ML indicators are stored in our **15-table Relational Database (PostgreSQL)** and served over REST APIs to the **FastAPI + React SOC UI**."

---

### Slide 8 — SYSTEM WORKFLOW *(~1:05)*
*(Image cue: Follow the S-shaped `End-to-End Detection, Threat Feed & Triage Workflow` diagram across Stages 1 to 9.)*

> **Say:**  
> "This slide details our **System Workflow** from packet capture to final report, matching the **9-stage pipeline diagram** on the right:  
> - **Stages 1 and 2 (Live Capture & Feed Sync):** Traffic enters either live from `eth0` or via offline `.pcap`/`.pcapng` replay, while our feed updater pulls and compiles **ET Open** and **Abuse.ch** threat signatures.  
> - **Stages 3 and 4 (Safe Collector & Parsing):** The collector tracks exact byte offsets and file sizes/inodes so zero log lines are lost or duplicated across log rotations, then validates Suricata EVE JSON and Zeek JSON/TSV formats.  
> - **Stage 5 (Normalize & Deduplicate):** Each connection receives a standard **Community ID v1** hash and unique event hash before database storage.  
> - **Stage 6 (Correlation):** Within a **60-second window**, matching Suricata alerts and Zeek sessions are linked at **95% confidence** for a Community ID match or **85% confidence** for an exact IP-and-port tuple match.  
> - **Stage 7 (ML Scoring):** Our **Isolation Forest** model scores numeric flow features and attaches **Z-score explanations** showing why the flow deviated.  
> - **Stages 8 and 9 (Triage & Reporting):** Analysts review, investigate, and resolve alerts with full audit trails, and export filtered **CSV, JSON, or ReportLab PDF** reports under role-based access control."

---

### Slide 9 — RESULTS: SYSTEM TESTING *(~1:00)*
*(Image cue: Point to the `Security Operations Overview` real website screenshot: green `LIVE SENSOR MODE` banner, `918` Total Events, `215` Open Alerts, `7` collectors, and real IPs at the bottom.)*

> **Say:**  
> "Moving to **System Testing Results**: all core components passed verification on our Windows 11 + Ubuntu-NIDS setup:  
> - **Backend Verification:** All **8 out of 8 automated tests** passed in **7.68 seconds**.  
> - **Threat Rules & Live Sensors:** **1,152 rules** loaded cleanly into Suricata with **0 failed rules**, running live alongside Zeek at the same time.  
> - **Live Data Capture:** As visible in the real dashboard screenshot on screen, the banner confirms **LIVE SENSOR MODE** is active with **0 demo fixtures**. We collected **918 real events** across **7 active collectors**, detecting **215 open alerts**, with live timeline charts comparing Suricata vs Zeek, severity counts, and real local/NTP/multicast talkers like `172.29.16.1` and `185.125.190.57`.  
> - **Offline PCAP Test:** Replaying our sample PCAP capture produced **10 normalized events**, **2 ML anomaly alerts**, and **0 parse errors**."

---

### Slide 10 — RESULTS: ML PERFORMANCE *(~0:55)*
*(Image cue: Point first to the `Confusion Matrix (Held-Out Test Split)` on the left, then each bar of the `Isolation Forest Evaluation Metrics` chart on the right.)*

> **Say:**  
> "Next, here are our **Machine Learning Performance Results**, evaluated on a clean held-out split (`synthetic_baseline_calibration`).  
> The Isolation Forest model was trained strictly on **924 normal flows** and tested on **396 unseen flows** (**360 normal** and **36 abnormal**).  
> - Looking at the **Confusion Matrix** on the left: it correctly classified **354 normal flows** (True Negatives) and caught **32 out of 36 anomalies** (True Positives), with only **6 false alarms** and **4 missed anomalies**.  
> - On the **Bar Chart** on the right:  
>   - **Precision is 84.21%** (`0.8421`), meaning roughly 84 out of every 100 ML alerts were true anomalies.  
>   - **Recall is 88.89%** (`0.8889`), catching almost 89% of all abnormal flows.  
>   - **F1-Score is 86.49%** (`0.8649`), showing strong overall balance.  
>   - And **False Positive Rate is just 1.67%** (`0.0167`), keeping analyst alert fatigue very low."

---

### Slide 11 — CONCLUSIONS *(~0:45)*
> **Say:**  
> "To **conclude**, SentinelNIDS delivers five clear outcomes:  
> 1. **One unified platform** instead of fragmented CLI tools, unifying Suricata alerts and Zeek logs in a **15-table PostgreSQL** schema.  
> 2. **Up-to-date detection** with **1,152 live ET Open and Abuse.ch rules** loaded with zero errors, plus safe offline **PCAP replay**.  
> 3. **Transparent Machine Learning**—no longer a black box—providing clear Z-score explanations alongside an **86.49% F1-score** and **1.67% false positive rate**.  
> 4. **Laptop-friendly execution** requiring only Windows 11 and Ubuntu WSL2 instead of expensive 32 GB SIEM servers.  
> 5. **Verified reliability** across **8/8 passing backend tests**, a clean **2,190-module** React build, and **918 live captured network events**."

---

### Slide 12 — FUTURE SCOPE *(~0:40)*
> **Say:**  
> "For our **Future Scope**, we plan six key upgrades:  
> 1. **Real-Time Push Alerts:** Using **WebSockets or Server-Sent Events (SSE)** so alerts appear instantly without refreshing.  
> 2. **Campus-Wide Sensor Grid:** Deploying Suricata and Zeek probes across multiple campus network segments streaming into one central database.  
> 3. **Attack Type Classification:** Adding supervised classifiers (**Random Forest, LightGBM**) to label specific attack families like DoS, Recon, or C2.  
> 4. **Encrypted Traffic Analysis:** Expanding **JA3/JA4 TLS fingerprinting** to flag suspicious HTTPS connections without decrypting private payloads.  
> 5. **Safe Blocking Suggestions:** Recommending firewall blocks for human approval with safe undo/rollback controls.  
> 6. **One-Click Packaging:** Containerizing with **Docker** for fast deployment anywhere."

---

### Slide 13 & Slide 14 — REFERENCES & THANK YOU *(~0:20)*
> **Say:**  
> "Here are our primary technical and academic **References**, spanning OISF Suricata, Zeek `v9.0.2`, Corelight Community ID v1, Wazuh, Security Onion, Isolation Forest by Liu et al. (2008), and the UNSW-NB15 dataset by Moustafa and Slay (2015).  
> *[Advance to Thank You slide]*  
> Thank you very much for listening. I am now ready to answer your questions or show a live demo."

---

## Suggested Changes & Fixes for Your PPT Slides

1. **CRITICAL — Fix Slide 1 (Title Page):**
   - Currently reads `"Vegetable Price Prediction and Early Warning System for Farmers"` and `"Semester: 7th"`. Update to your actual NIDS title (*"Design and Development of an Intelligent Network Intrusion Detection and Security Monitoring Platform Using Suricata, Zeek, Python, and Machine Learning"*), `"8th Semester / Final Year"` (or `2025–2026`), and add your supervisor **Dr. Santi Kumari Behera**.
2. **CRITICAL — Fix Slide 6 (`LITERATURE SURVEY`) vs. Slide 13 (`REFERENCES`) Mismatch:**
   - Slide 6 cites 6 papers (`Wang & Avrianto 2025`, `Blinov & Svatovskiy 2024`, `Raharjo & Salman 2023`, `Asad et al. 2023`, `Layeghy & Portmann 2022`, `Sarhan et al. 2020`), **none** of which appear on Slide 13 (`REFERENCES`)! Meanwhile Slide 13 lists `Liu et al. 2008` and `Moustafa & Slay 2015`, which aren't in Slide 6's table.
   - **Fix:** Either add those 6 Literature Survey papers (after verifying exact titles/venues) to Slide 13, **or** update Slide 6 so it matches your verified report references (`OISF Suricata`, `Zeek`, `Wazuh / Security Onion`, `Liu et al. 2008 Isolation Forest`, `UNSW-NB15 Moustafa & Slay 2015`, `CIC-IDS2017 Sharafaldin et al. 2018`). Also double-check every paper title/author/year in Slide 6 before viva!
3. **Update Slide 7 (`SYSTEM ARCHITECTURE`) Image:**
   - Your diagram currently contains an orange box labeled **`Demo Data Injector` / `Demo Payloads`**. Since you run in **Live Sensor Mode** with automated Threat Feeds & PCAP Replay, replace `"Demo Data Injector"` with **"Threat Feed Updater (ET Open + Abuse.ch)"** and **"PCAP Replay (`suricata -r` / `zeek -Cr`)"** (we already generated a clean version in `docs/presentation_assets/fig_live_architecture.png`!).
4. **Fix 3 Small Text Typos Inside Slide 8 (`SYSTEM WORKFLOW`) Diagram + Step Alignment:**
   - **Stage 2** says `"signatures signatures"` (duplicate word `"signatures"`!).
   - **Stage 3** says `"inode size of Zeek logs"` (change to `"inode/size of eve.json & Zeek logs"`).
   - **Stage 4** says `"parses errors"` (change to `"records parse errors"`).
   - Also, your bullet text has **7 Steps**, while the diagram shows **9 Stages** (`Stage 1–9`). Matching bullet numbering (`1–9` or adding Threat Feed Sync & Reporting explicitly) avoids confusion.
5. **Clarify Slide 9 (`RESULTS: SYSTEM TESTING`) Wording + Add Sensors Proof:**
   - Bullet 5 currently says `"10 events, 2 alerts, 2 ML alerts and 0 errors"`—that sounds like `4` alerts total, whereas `lab_sample.pcap` produced `10` events and `2` alerts (both generated by ML). Change to: **`"10 events, 2 ML alerts, and 0 parse errors"`**.
   - Consider adding a small inset screenshot of the **Sensors & Threat Feeds** page (`docs/presentation_assets/live_ui_sensors_live.png`) so the audience visually sees the `1,152` active ET Open/Abuse.ch rules and PCAP replay UI!
6. **Complete Slide 10 (`RESULTS: ML PERFORMANCE`) Bullet Summary:**
   - Right now your bullet text only states **Precision (`84.21%`)**, even though the chart shows **Recall (`88.89%`)**, **F1-Score (`86.49%`)**, and **False Positive Rate (`1.67%`)** plus Confusion Matrix counts (`TN=354, TP=32, FP=6, FN=4`). Adding 2 short bullets for Recall, F1-Score, and FPR makes the slide text match the chart completely.
   - Also mention why the chart header says `(synthetic_baseline_calibration)` (synthetic calibration split for reproducible baseline metrics, distinct from live traffic) and optionally show `live_ui_alert_detail.png` (Z-score table) to prove live explainability!
7. **Slide 13 (`REFERENCES`) Completeness:**
   - Add **Proofpoint Emerging Threats Open & Abuse.ch**, **CIC-IDS2017 (Sharafaldin et al., 2018)**, **Scikit-learn (Pedregosa et al., 2011)**, and **FastAPI** (numbered `[8]`–`[10]`), plus full citations for whatever papers remain in Slide 6.
