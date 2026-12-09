# SentinelNIDS User Guide

1. **Sign In:** Open http://localhost:5173 and log in with `admin` / `Admin@1234` (or `analyst` / `viewer`).
2. **Load Demo Data:** On the **Overview** page, click **Load Demo Sample Logs** to ingest sanitized Suricata (`eve.json`) and Zeek (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `weird.log`) records.
3. **Investigate Events & Connections:** Browse **Live Events**, **Connections**, and **DNS Activity** to search by IP, protocol, event type, or Community ID, and inspect preserved raw payloads.
4. **Triage Alerts:** Open **Alerts** and click any alert title to view **Alert Details**, correlated evidence from both engines, ML z-score explanations, update status (`New -> Investigating -> Resolved / False Positive`), and record analyst notes.
5. **Upload Custom Logs:** Go to **Sensors & Collectors** to poll local paths on `D:` or upload an exported Suricata `eve.json` or Zeek TSV/JSON log file.
6. **Generate Reports:** Go to **Reports** to export timestamped **CSV**, **PDF**, or **JSON** reports with optional date filters.
7. **Manage Allowlists & Settings:** Under **Settings**, Admins/Analysts can add auditable allowlist suppression rules, toggle ML inference, or adjust the correlation time window.
