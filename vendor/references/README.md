# Upstream Reference Notes

This directory stores verified documentation notes and integration schemas derived from official upstream documentation.

## 1. Suricata (`suricata-8.0.8`)
- Official docs: https://docs.suricata.io/
- EVE JSON output format:
  - Line-delimited JSON (`eve.json`)
  - Common fields: `timestamp`, `flow_id`, `pcap_cnt`, `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `app_proto`, `community_id` (when `community-id: true` is enabled in `eve-log`)
  - Alert sub-object (`event_type: "alert"`): `alert.action`, `alert.gid`, `alert.signature_id`, `alert.rev`, `alert.signature`, `alert.category`, `alert.severity` (1=High/Critical, 2=Medium, 3=Low, 4+=Informational in ET/Suricata conventions)
  - Other `event_type` values: `flow`, `dns`, `http`, `tls`, `fileinfo`, `anomaly`, `stats`

## 2. Zeek (`v9.0.2`)
- Official docs: https://docs.zeek.org/
- Supported log files for this platform:
  - `conn.log` (`ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `orig_pkts`, `resp_pkts`, `community_id` when `policy/protocols/conn/community-id-logging` is loaded)
  - `dns.log` (`ts`, `uid`, `id.*`, `proto`, `query`, `qtype_name`, `rcode_name`, `answers`, `TTLs`, `rejected`)
  - `http.log` (`ts`, `uid`, `id.*`, `method`, `host`, `uri`, `user_agent`, `status_code`, `request_body_len`, `response_body_len`)
  - `ssl.log` (`ts`, `uid`, `id.*`, `version`, `cipher`, `server_name`, `established`, `validation_status`)
  - `notice.log` (`ts`, `uid`, `id.*`, `note`, `msg`, `sub`, `src`, `dst`, `p`, `actions`)
  - `weird.log` (`ts`, `uid`, `id.*`, `name`, `addl`, `notice`, `peer`)
- Output formats supported by our parser:
  - Standard Zeek TSV ASCII logs (parsing `#separator`, `#empty_field`, `#unset_field`, `#fields`, `#types` headers)
  - Zeek JSON logs (`redef LogAscii::use_json = T;` with `JSON::TS_EPOCH` or `JSON::TS_ISO8601`)
