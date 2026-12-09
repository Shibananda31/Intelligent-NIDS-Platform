import ipaddress
import socket
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models.nids import NetworkEvent


_PTR_CACHE: Dict[str, Optional[str]] = {}


def _is_local_or_multicast(ip: Optional[str]) -> Optional[str]:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            return "Loopback (Localhost)"
        if addr.is_multicast:
            if ip in ("224.0.0.251", "ff02::fb"):
                return "Local mDNS (224.0.0.251)"
            return "Multicast Network"
        if addr.is_link_local:
            return "Link-Local Host"
        if addr.is_private:
            if ip.startswith("172.29."):
                return "WSL2 / Host LAN"
            return "Private LAN Host"
    except ValueError:
        return None
    return None


def _cached_ptr(ip: str) -> Optional[str]:
    if ip in _PTR_CACHE:
        return _PTR_CACHE[ip]
    if len(_PTR_CACHE) > 2000:
        _PTR_CACHE.clear()
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(0.25)
        host, _, _ = socket.gethostbyaddr(ip)
        _PTR_CACHE[ip] = host.rstrip(".")
    except Exception:
        _PTR_CACHE[ip] = None
    finally:
        socket.setdefaulttimeout(old_timeout)
    return _PTR_CACHE[ip]


def _extract_dns_map(db: Session) -> Dict[str, str]:
    dns_map: Dict[str, str] = {}
    dns_rows = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.event_type == "dns")
        .order_by(NetworkEvent.event_timestamp.desc())
        .limit(400)
        .all()
    )
    for row in dns_rows:
        raw = row.raw_event or {}
        qname = None
        answers: List[str] = []
        if row.source_engine == "zeek":
            qname = raw.get("query")
            ans = raw.get("answers")
            if isinstance(ans, list):
                answers = [str(a) for a in ans]
        else:
            dns_obj = raw.get("dns") or {}
            qname = dns_obj.get("rrname")
            if isinstance(dns_obj.get("answers"), list):
                answers = [str(a.get("rdata")) for a in dns_obj["answers"] if isinstance(a, dict) and a.get("rdata")]
            elif dns_obj.get("rdata"):
                answers = [str(dns_obj.get("rdata"))]
        if qname:
            for ip in answers:
                if ip not in dns_map:
                    dns_map[ip] = str(qname)
    return dns_map


def _extract_comm_id_domains(db: Session) -> Dict[str, Tuple[str, str]]:
    """Maps community_id -> (domain, method) from ssl/tls and http logs."""
    cid_map: Dict[str, Tuple[str, str]] = {}
    rows = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.event_type.in_(["ssl", "tls", "http"]), NetworkEvent.community_id.isnot(None))
        .order_by(NetworkEvent.event_timestamp.desc())
        .limit(500)
        .all()
    )
    for row in rows:
        cid = row.community_id
        if not cid or cid in cid_map:
            continue
        raw = row.raw_event or {}
        if row.event_type in ("ssl", "tls"):
            sni = raw.get("server_name") or (raw.get("tls") or {}).get("sni")
            if sni:
                cid_map[cid] = (str(sni), "TLS SNI")
        elif row.event_type == "http":
            host = raw.get("host") or (raw.get("http") or {}).get("hostname")
            if host:
                cid_map[cid] = (str(host), "HTTP Host")
    return cid_map


def _extract_metrics(ev: NetworkEvent) -> Tuple[int, int]:
    raw = ev.raw_event or {}
    if ev.source_engine == "zeek":
        pkts = int((raw.get("orig_pkts") or 0) + (raw.get("resp_pkts") or 0))
        byt = int((raw.get("orig_bytes") or 0) + (raw.get("resp_bytes") or 0))
        return pkts, byt
    flow = raw.get("flow") or {}
    pkts = int((flow.get("pkts_toserver") or 0) + (flow.get("pkts_toclient") or 0))
    byt = int((flow.get("bytes_toserver") or 0) + (flow.get("bytes_toclient") or 0))
    return pkts, byt


def _resolve_origin(
    ev: NetworkEvent,
    dns_map: Dict[str, str],
    cid_map: Dict[str, Tuple[str, str]],
    allow_ptr: bool = True,
) -> Tuple[str, str, bool]:
    """Returns (website_or_origin, resolution_method, is_identified)."""
    raw = ev.raw_event or {}

    # 1. Direct TLS SNI
    if ev.event_type in ("ssl", "tls"):
        sni = raw.get("server_name") or (raw.get("tls") or {}).get("sni")
        if sni:
            return str(sni), "TLS SNI", True

    # 2. Direct HTTP Host
    if ev.event_type == "http":
        host = raw.get("host") or (raw.get("http") or {}).get("hostname")
        if host:
            return str(host), "HTTP Host", True

    # 3. Direct DNS Query
    if ev.event_type == "dns":
        qname = raw.get("query") or (raw.get("dns") or {}).get("rrname")
        if qname:
            return str(qname), "DNS Query", True

    # 4. Community ID match (TLS SNI or HTTP Host from same connection)
    if ev.community_id and ev.community_id in cid_map:
        dom, meth = cid_map[ev.community_id]
        return dom, meth, True

    # 5. DNS Answer IP lookup
    for ip in (ev.dest_ip, ev.src_ip):
        if ip and ip in dns_map:
            return dns_map[ip], "DNS Cache", True

    # 6. Well-known service / Local LAN
    if ev.dest_port == 123 or ev.src_port == 123:
        for ip in (ev.dest_ip, ev.src_ip):
            if ip and not _is_local_or_multicast(ip):
                ptr = _cached_ptr(ip) if allow_ptr else None
                return (ptr or f"NTP Time Server ({ip})"), ("PTR Lookup" if ptr else "Local Service"), True

    for ip in (ev.dest_ip, ev.src_ip):
        if ip and not _is_local_or_multicast(ip):
            if allow_ptr:
                ptr = _cached_ptr(ip)
                if ptr:
                    return ptr, "PTR Lookup", True

    local_lbl = _is_local_or_multicast(ev.dest_ip) or _is_local_or_multicast(ev.src_ip)
    if local_lbl:
        return local_lbl, "Local Service", True

    return "Unknown Packet", "Unknown", False


class PacketOriginService:
    @staticmethod
    def list_live_packets(
        db: Session,
        filter_mode: str = "all",
        q: Optional[str] = None,
        limit: int = 80,
    ) -> Dict[str, Any]:
        rows = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.event_type != "stats")
            .order_by(NetworkEvent.event_timestamp.desc())
            .limit(300)
            .all()
        )
        dns_map = _extract_dns_map(db)
        cid_map = _extract_comm_id_domains(db)

        items: List[Dict[str, Any]] = []
        identified_count = 0
        unknown_count = 0

        for ev in rows:
            # Cap synchronous PTR lookups on first page so API stays fast
            website_name, method, is_known = _resolve_origin(ev, dns_map, cid_map, allow_ptr=(len(_PTR_CACHE) < 120))
            if is_known:
                identified_count += 1
            else:
                unknown_count += 1

            if filter_mode == "known" and not is_known:
                continue
            if filter_mode == "unknown" and is_known:
                continue

            if q:
                ql = q.lower()
                hay = f"{website_name} {ev.src_ip or ''} {ev.dest_ip or ''} {ev.protocol or ''} {ev.app_protocol or ''}".lower()
                if ql not in hay:
                    continue

            pkts, byt = _extract_metrics(ev)
            src_local = _is_local_or_multicast(ev.src_ip) is not None
            dst_local = _is_local_or_multicast(ev.dest_ip) is not None
            if src_local and not dst_local:
                direction = "Outbound"
            elif not src_local and dst_local:
                direction = "Inbound"
            else:
                direction = "Local / Internal"

            items.append(
                {
                    "id": str(ev.id),
                    "event_timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else None,
                    "source_engine": ev.source_engine,
                    "event_type": ev.event_type,
                    "severity": ev.severity,
                    "src_ip": ev.src_ip,
                    "src_port": ev.src_port,
                    "dest_ip": ev.dest_ip,
                    "dest_port": ev.dest_port,
                    "protocol": ev.protocol,
                    "app_protocol": ev.app_protocol,
                    "website_name": website_name,
                    "resolution_method": method,
                    "is_identified": is_known,
                    "direction": direction,
                    "pkts_total": pkts,
                    "bytes_total": byt,
                    "community_id": ev.community_id,
                }
            )
            if len(items) >= limit:
                break

        return {
            "total_inspected": len(rows),
            "identified_count": identified_count,
            "unknown_count": unknown_count,
            "items": items,
        }
