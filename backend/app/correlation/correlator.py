from datetime import timedelta
from typing import List, Tuple, Optional
from sqlalchemy.orm import Session

from app.models.nids import NetworkEvent, Alert, AlertStatusHistory, AllowlistRule


class CorrelationEngine:
    """
    Conservatively correlates Suricata alerts and Zeek telemetry using Community ID v1
    and 5-tuple matching within a configurable time window.
    """

    @staticmethod
    def _is_suppressed(db: Session, event: NetworkEvent) -> Tuple[bool, Optional[str]]:
        rules = db.query(AllowlistRule).filter(AllowlistRule.is_active == True).all()
        for rule in rules:
            if rule.match_type == "ip" and rule.match_value in (event.src_ip, event.dest_ip):
                return True, f"Suppressed by IP allowlist ({rule.match_value}): {rule.reason}"
            if rule.match_type == "signature" and event.signature and rule.match_value.lower() in event.signature.lower():
                return True, f"Suppressed by signature allowlist ({rule.match_value}): {rule.reason}"
            if rule.match_type == "community_id" and event.community_id == rule.match_value:
                return True, f"Suppressed by Community ID allowlist: {rule.reason}"
        return False, None

    @staticmethod
    def _find_related_events(
        db: Session,
        event: NetworkEvent,
        window_seconds: int = 60,
    ) -> Tuple[List[NetworkEvent], List[str], float]:
        start_ts = event.event_timestamp - timedelta(seconds=window_seconds)
        end_ts = event.event_timestamp + timedelta(seconds=window_seconds)

        # 1. Exact Community ID correlation (highest confidence)
        if event.community_id:
            cid_matches = (
                db.query(NetworkEvent)
                .filter(
                    NetworkEvent.id != event.id,
                    NetworkEvent.community_id == event.community_id,
                    NetworkEvent.event_timestamp >= start_ts,
                    NetworkEvent.event_timestamp <= end_ts,
                )
                .limit(20)
                .all()
            )
            if cid_matches:
                return cid_matches, ["community_id", "timestamp_window"], 0.95

        # 2. Exact 5-tuple fallback (when ports and IPs are both present)
        if event.src_ip and event.dest_ip and event.src_port is not None and event.dest_port is not None:
            tuple_matches = (
                db.query(NetworkEvent)
                .filter(
                    NetworkEvent.id != event.id,
                    NetworkEvent.src_ip == event.src_ip,
                    NetworkEvent.dest_ip == event.dest_ip,
                    NetworkEvent.src_port == event.src_port,
                    NetworkEvent.dest_port == event.dest_port,
                    NetworkEvent.protocol == event.protocol,
                    NetworkEvent.event_timestamp >= start_ts,
                    NetworkEvent.event_timestamp <= end_ts,
                )
                .limit(20)
                .all()
            )
            if tuple_matches:
                return tuple_matches, ["5-tuple", "timestamp_window"], 0.85

        return [], ["single_engine_observation"], 0.70

    @classmethod
    def process_event_for_alerts(
        cls,
        db: Session,
        event: NetworkEvent,
        window_seconds: int = 60,
    ) -> Optional[Alert]:
        should_alert = (
            (event.source_engine == "suricata" and event.event_type in ("alert", "anomaly"))
            or (event.source_engine == "zeek" and event.event_type == "notice")
        )
        if not should_alert:
            return None

        # Avoid duplicate alert for the exact same primary event
        if event.associated_alerts:
            return event.associated_alerts[0]

        related, matched_fields, confidence = cls._find_related_events(db, event, window_seconds)
        suppressed, suppress_reason = cls._is_suppressed(db, event)

        engines = sorted({event.source_engine, *(r.source_engine for r in related)})
        source_engine = "correlated" if len(engines) > 1 else event.source_engine

        title = event.signature or f"{event.source_engine.upper()} {event.event_type.upper()} Alert"
        description = (
            f"{event.category or 'Security Event'} observed from "
            f"{event.src_ip}:{event.src_port or '*'} -> {event.dest_ip}:{event.dest_port or '*'} "
            f"({event.protocol})."
        )
        if len(related) > 0:
            description += f" Correlated with {len(related)} supporting telemetry event(s) using {', '.join(matched_fields)}."

        alert = Alert(
            title=(title[:252] + "...") if len(title) > 255 else title,
            description=description,
            source_engine=(source_engine or "")[:20],
            severity=event.severity,
            status="new",
            src_ip=event.src_ip[:45] if event.src_ip else None,
            src_port=event.src_port,
            dest_ip=event.dest_ip[:45] if event.dest_ip else None,
            dest_port=event.dest_port,
            protocol=event.protocol[:15] if event.protocol else None,
            signature=(event.signature[:252] + "...") if event.signature and len(event.signature) > 255 else event.signature,
            category=(event.category[:117] + "...") if event.category and len(event.category) > 120 else event.category,
            community_id=event.community_id[:100] if event.community_id else None,
            confidence_score=confidence,
            is_suppressed=suppressed,
            is_demo=event.is_demo,
            alert_metadata={
                "correlation_evidence": {
                    "matched_fields": matched_fields,
                    "window_seconds": window_seconds,
                    "correlated_event_count": len(related) + 1,
                    "engines_observed": engines,
                },
                "suppression_reason": suppress_reason,
            },
        )
        alert.events.append(event)
        for rel in related:
            if rel not in alert.events:
                alert.events.append(rel)

        db.add(alert)
        db.flush()
        db.add(
            AlertStatusHistory(
                alert_id=alert.id,
                username="system",
                old_status=None,
                new_status="new",
                comment=f"Alert generated via {source_engine} pipeline (confidence={confidence:.2f})",
            )
        )
        return alert
