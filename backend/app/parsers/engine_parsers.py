import json
import base64
import hashlib
import socket
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple


def compute_community_id(
    src_ip: str,
    src_port: Optional[int],
    dest_ip: str,
    dest_port: Optional[int],
    proto_str: str,
    seed: int = 0,
) -> str:
    """Computes Community ID v1 hash for 5-tuple network flow correlation."""
    try:
        if not src_ip or not dest_ip:
            return ""
        proto_map = {"TCP": 6, "UDP": 17, "ICMP": 1, "ICMPV6": 58, "SCTP": 132}
        proto_num = proto_map.get(str(proto_str).upper(), 6)

        is_v6 = ":" in src_ip or ":" in dest_ip
        af = socket.AF_INET6 if is_v6 else socket.AF_INET
        src_bytes = socket.inet_pton(af, src_ip)
        dest_bytes = socket.inet_pton(af, dest_ip)

        p1 = int(src_port) if src_port is not None else 0
        p2 = int(dest_port) if dest_port is not None else 0

        if (src_bytes, p1) < (dest_bytes, p2):
            ip1, port1, ip2, port2 = src_bytes, p1, dest_bytes, p2
        else:
            ip1, port1, ip2, port2 = dest_bytes, p2, src_bytes, p1

        buf = bytearray()
        buf.extend(seed.to_bytes(2, byteorder="big"))
        buf.extend(ip1)
        buf.extend(ip2)
        buf.extend(proto_num.to_bytes(1, byteorder="big"))
        buf.extend((0).to_bytes(1, byteorder="big"))
        if proto_num in (6, 17, 132):
            buf.extend(port1.to_bytes(2, byteorder="big"))
            buf.extend(port2.to_bytes(2, byteorder="big"))
        else:
            buf.extend(port1.to_bytes(2, byteorder="big"))
            buf.extend(port2.to_bytes(2, byteorder="big"))

        digest = hashlib.sha1(buf).digest()
        return f"1:{base64.b64encode(digest).decode('ascii')}"
    except Exception:
        return ""


def compute_event_hash(source_engine: str, raw_line: str) -> str:
    payload = f"{source_engine}:{raw_line.strip()}".encode("utf-8", errors="ignore")
    return hashlib.sha256(payload).hexdigest()


def _parse_timestamp(ts_val: Any) -> datetime:
    if isinstance(ts_val, (int, float)):
        return datetime.fromtimestamp(float(ts_val), tz=timezone.utc).replace(tzinfo=None)
    if isinstance(ts_val, str) and ts_val.strip():
        s = ts_val.strip()
        try:
            return datetime.fromtimestamp(float(s), tz=timezone.utc).replace(tzinfo=None)
        except ValueError:
            pass
        try:
            # Handle Suricata +0000 / +0530 or Z offsets
            if len(s) >= 5 and s[-5] in ("+", "-") and s[-4:].isdigit():
                s = s[:-2] + ":" + s[-2:]
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except Exception:
            pass
    return datetime.utcnow()


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "" or val == "-":
        return None
    try:
        return int(val)
    except Exception:
        return None


class SuricataParser:
    """Parses Suricata EVE JSON records into the normalized platform schema."""

    @staticmethod
    def parse_line(line: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if not line or not line.strip():
            return None, None
        raw_str = line.strip()
        try:
            raw = json.loads(raw_str)
            if not isinstance(raw, dict):
                return None, "Suricata EVE line is not a JSON object"
        except Exception as exc:
            return None, f"Invalid Suricata JSON: {exc}"

        event_type = str(raw.get("event_type") or "unknown")
        ts = _parse_timestamp(raw.get("timestamp"))

        src_ip = raw.get("src_ip") or None
        src_port = _safe_int(raw.get("src_port"))
        dest_ip = raw.get("dest_ip") or None
        dest_port = _safe_int(raw.get("dest_port"))
        proto = str(raw.get("proto") or "UNKNOWN").upper()
        app_proto = str(raw.get("app_proto") or "") or None
        community_id = raw.get("community_id") or ""

        if not community_id and src_ip and dest_ip:
            community_id = compute_community_id(src_ip, src_port, dest_ip, dest_port, proto)

        severity = 5
        signature = None
        category = None

        if event_type == "alert" and isinstance(raw.get("alert"), dict):
            alert_info = raw["alert"]
            signature = alert_info.get("signature")
            category = alert_info.get("category")
            raw_sev = _safe_int(alert_info.get("severity")) or 3
            if raw_sev <= 1:
                severity = 1
            elif raw_sev == 2:
                severity = 3
            else:
                severity = 4
        elif event_type == "anomaly":
            anom = raw.get("anomaly") or {}
            signature = anom.get("event") or "Suricata Protocol Anomaly"
            category = anom.get("type") or "Protocol Anomaly"
            severity = 3
        elif event_type == "dns" and isinstance(raw.get("dns"), dict):
            dns_obj = raw["dns"]
            rrname = dns_obj.get("rrname")
            if rrname:
                signature = f"DNS {dns_obj.get('type', 'query')}: {rrname}"
            category = "DNS Activity"
        elif event_type == "http" and isinstance(raw.get("http"), dict):
            http_obj = raw["http"]
            signature = f"HTTP {http_obj.get('http_method', '')} {http_obj.get('url', '')}".strip()
            category = "HTTP Activity"

        return {
            "source_engine": "suricata",
            "event_type": event_type,
            "event_timestamp": ts,
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "protocol": proto,
            "app_protocol": app_proto,
            "severity": severity,
            "signature": signature,
            "category": category,
            "community_id": community_id or None,
            "event_hash": compute_event_hash("suricata", raw_str),
            "raw_event": raw,
        }, None


class ZeekTSVHeader:
    """Tracks Zeek ASCII TSV header metadata (#separator, #fields, #types)."""

    def __init__(self) -> None:
        self.separator: str = "\t"
        self.empty_field: str = "(empty)"
        self.unset_field: str = "-"
        self.path: Optional[str] = None
        self.fields: List[str] = []
        self.types: List[str] = []

    def process_header_line(self, line: str) -> bool:
        if not line.startswith("#"):
            return False
        if line.startswith("#separator "):
            sep = line[len("#separator "):].strip()
            self.separator = "\t" if sep == "\\x09" else sep
        elif line.startswith("#empty_field"):
            parts = line.split(self.separator, 1)
            if len(parts) == 2:
                self.empty_field = parts[1].strip()
        elif line.startswith("#unset_field"):
            parts = line.split(self.separator, 1)
            if len(parts) == 2:
                self.unset_field = parts[1].strip()
        elif line.startswith("#path"):
            parts = line.split(self.separator, 1)
            if len(parts) == 2:
                self.path = parts[1].strip()
        elif line.startswith("#fields"):
            self.fields = line.split(self.separator)[1:]
            self.fields = [f.strip() for f in self.fields]
        elif line.startswith("#types"):
            self.types = line.split(self.separator)[1:]
            self.types = [t.strip() for t in self.types]
        return True

    def row_to_dict(self, line: str) -> Optional[Dict[str, Any]]:
        if not self.fields:
            return None
        parts = line.rstrip("\r\n").split(self.separator)
        if len(parts) != len(self.fields):
            return None
        record: Dict[str, Any] = {}
        for idx, field in enumerate(self.fields):
            val = parts[idx]
            ftype = self.types[idx] if idx < len(self.types) else "string"
            if val == self.unset_field:
                continue
            if val == self.empty_field:
                record[field] = ""
                continue
            if ftype in ("port", "count", "int"):
                try:
                    record[field] = int(val)
                except ValueError:
                    record[field] = val
            elif ftype in ("time", "interval", "double"):
                try:
                    record[field] = float(val)
                except ValueError:
                    record[field] = val
            elif ftype == "bool":
                record[field] = val in ("T", "true", "True", "1")
            elif ftype.startswith("vector") or ftype.startswith("set"):
                record[field] = val.split(",")
            else:
                record[field] = val
        return record


class ZeekParser:
    """Parses both Zeek JSON lines and Zeek TSV ASCII logs into normalized events."""

    @staticmethod
    def _normalize_record(raw: Dict[str, Any], log_type: str, raw_str: str) -> Dict[str, Any]:
        ts = _parse_timestamp(raw.get("ts"))
        id_obj = raw.get("id") if isinstance(raw.get("id"), dict) else {}

        src_ip = id_obj.get("orig_h") or raw.get("id.orig_h") or raw.get("src") or raw.get("src_ip")
        src_port = _safe_int(id_obj.get("orig_p") or raw.get("id.orig_p") or raw.get("src_port"))
        dest_ip = id_obj.get("resp_h") or raw.get("id.resp_h") or raw.get("dst") or raw.get("dest_ip")
        dest_port = _safe_int(id_obj.get("resp_p") or raw.get("id.resp_p") or raw.get("p") or raw.get("dest_port"))
        proto = str(raw.get("proto") or "TCP").upper()
        service = raw.get("service") or raw.get("app_proto") or (log_type if log_type in ("dns", "http", "ssl") else None)
        community_id = raw.get("community_id") or ""

        if not community_id and src_ip and dest_ip:
            community_id = compute_community_id(src_ip, src_port, dest_ip, dest_port, proto)

        severity = 5
        signature = f"Zeek {log_type.upper()} Observation"
        category = f"Network Metadata ({log_type})"

        if log_type == "notice":
            note_name = raw.get("note") or "Zeek Notice"
            signature = f"{note_name}: {raw.get('msg', '')}".strip(": ")
            category = "Zeek Notice"
            severity = 2 if "Password" in str(note_name) or "Scan" in str(note_name) else 3
        elif log_type == "weird":
            signature = f"Zeek Weird: {raw.get('name', 'unknown')}"
            category = "Protocol Anomaly (Zeek)"
            severity = 4
        elif log_type == "dns" and raw.get("query"):
            signature = f"DNS {raw.get('qtype_name', 'A')}: {raw.get('query')}"
            category = "DNS Activity"
        elif log_type == "http" and raw.get("uri"):
            signature = f"HTTP {raw.get('method', 'GET')} {raw.get('host', '')}{raw.get('uri', '')}"
            category = "HTTP Activity"
        elif log_type == "ssl" and raw.get("server_name"):
            signature = f"TLS {raw.get('version', '')} SNI: {raw.get('server_name')}".strip()
            category = "TLS Metadata"

        return {
            "source_engine": "zeek",
            "event_type": log_type,
            "event_timestamp": ts,
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "protocol": proto,
            "app_protocol": str(service) if service else None,
            "severity": severity,
            "signature": signature[:255] if signature else None,
            "category": category,
            "community_id": community_id or None,
            "event_hash": compute_event_hash(f"zeek:{log_type}", raw_str),
            "raw_event": raw,
        }

    @staticmethod
    def parse_line(
        line: str,
        log_type: str = "conn",
        tsv_header: Optional[ZeekTSVHeader] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if not line or not line.strip():
            return None, None
        raw_str = line.strip()
        if raw_str.startswith("#"):
            if tsv_header is not None:
                tsv_header.process_header_line(raw_str)
            return None, None

        if raw_str.startswith("{") and raw_str.endswith("}"):
            try:
                raw = json.loads(raw_str)
                if not isinstance(raw, dict):
                    return None, "Zeek JSON line is not an object"
                return ZeekParser._normalize_record(raw, log_type, raw_str), None
            except Exception as exc:
                return None, f"Invalid Zeek JSON ({log_type}): {exc}"

        if tsv_header is not None and tsv_header.fields:
            raw = tsv_header.row_to_dict(line)
            if raw is None:
                return None, f"Malformed Zeek TSV row ({log_type})"
            effective_type = tsv_header.path or log_type
            return ZeekParser._normalize_record(raw, effective_type, raw_str), None

        return None, f"Unrecognized Zeek log line format ({log_type})"
