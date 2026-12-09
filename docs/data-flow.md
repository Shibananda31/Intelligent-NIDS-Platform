# Data Flow & Normalization Specification

## 1. Event Pipeline Sequence

1. **Ingestion:** `FileCollector` tails `eve.json` (Suricata) and `conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log` (Zeek).
2. **Parsing:**
   - Suricata parser extracts `timestamp`, `event_type`, `flow_id`, IP/ports, `proto`, `app_proto`, `alert`, `community_id`.
   - Zeek parser parses header `#fields` and `#types` (for TSV) or JSON objects, mapping field types (time, port, addr, string, count).
3. **Normalization:** Map disparate fields into `NormalizedEvent`:
   - `timestamp` -> ISO8601 UTC DateTime.
   - `source_engine` -> `"suricata"` | `"zeek"` | `"ml"`.
   - `event_type` -> `"alert"` | `"conn"` | `"dns"` | `"http"` | `"ssl"` | `"notice"` | `"weird"`.
   - `src_ip`, `src_port`, `dest_ip`, `dest_port`, `protocol`, `app_protocol`.
   - `severity` -> `1` (Critical), `2` (High), `3` (Medium), `4` (Low), `5` (Info).
   - `community_id` -> Source Community ID v1 string or computed fallback.
4. **Correlation:** Match Suricata alerts and Zeek connections using:
   - Match condition: Same `community_id` OR exact 5-tuple (`src_ip`, `src_port`, `dest_ip`, `dest_port`, `protocol`) within configurable time window `[T_event - 60s, T_event + 60s]`.
   - Result: Correlated `Alert` record referencing evidence `network_events`.
5. **Machine Learning Inference:**
   - Extract numerical features from normalized connection flows (`duration`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`, `src_port`, `dest_port`, `proto_code`).
   - Run Isolation Forest anomaly detection.
   - If anomaly score < threshold, generate an ML Anomaly Alert with explainable feature contributions.
6. **Persistence & API Serving:** Store normalized events and alerts in PostgreSQL, exposed via FastAPI REST endpoints to the React frontend.
