from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, Form, Response, WebSocket, WebSocketDisconnect, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.security import (
    verify_password,
    hash_password,
    create_access_token,
    get_current_user,
    decode_token_username,
    require_roles,
)
from app.models.nids import (
    User,
    Role,
    Sensor,
    Collector,
    NetworkEvent,
    Alert,
    AlertStatusHistory,
    AnalystNote,
    DetectionRuleMetadata,
    AllowlistRule,
    MLModelVersion,
    Report,
    AuditLog,
    SystemSetting,
)
from app.schemas.nids import (
    TokenResponse,
    UserCreate,
    AlertStatusUpdate,
    AnalystNoteCreate,
    AllowlistCreate,
    SettingsUpdate,
    MLToggleRequest,
    ReportExportRequest,
)
from app.collectors.file_collector import FileCollectorService
from app.services.ingestion_service import IngestionService
from app.services.feeds_service import ThreatFeedService
from app.services.pcap_service import PcapReplayService
from app.services.packet_origin_service import PacketOriginService
from app.services.ws_manager import ws_manager
from app.ml.inference import MLInferenceService
from app.reporting.report_service import (
    build_report_payload,
    export_report_csv,
    export_report_pdf,
    record_generated_report,
)

router = APIRouter()
IST_TZ = timezone(timedelta(hours=5, minutes=30))


def _to_ist_dt(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).astimezone(IST_TZ)
    return dt.astimezone(IST_TZ)


def _log_audit(db: Session, user: User, action: str, target: str, details: dict | None = None):
    db.add(
        AuditLog(
            user_id=user.id,
            username=user.username,
            action=action,
            target_resource=target,
            details=details or {},
        )
    )


def _is_demo_mode(db: Session) -> bool:
    row = db.query(SystemSetting).filter(SystemSetting.key == "demo_mode").first()
    if row:
        return row.value.lower() in ("true", "1", "yes")
    return settings.DEMO_MODE


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    try:
        db.execute(func.count(User.id))
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "error",
        "demo_mode": _is_demo_mode(db),
        "ml_model_available": MLInferenceService.is_model_available(),
        "version": settings.VERSION,
    }


@router.post("/auth/login", response_model=TokenResponse)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username, User.is_active == True).first()
    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    token = create_access_token({"sub": user.username, "role": user.role})
    _log_audit(db, user, "user_login", f"user:{user.username}")
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "username": user.username, "email": user.email, "role": user.role},
    }


@router.get("/auth/me")
def get_me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
    }


@router.get("/users")
def list_users(
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        }
        for u in users
    ]


@router.post("/users", status_code=201)
def create_user(
    payload: UserCreate,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if db.query(User).filter(or_(User.username == payload.username, User.email == payload.email)).first():
        raise HTTPException(status_code=400, detail="Username or email already exists")
    role_obj = db.query(Role).filter(Role.name == payload.role).first()
    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role_id=role_obj.id if role_obj else None,
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    _log_audit(db, current_user, "create_user", f"user:{payload.username}", {"role": payload.role})
    db.commit()
    db.refresh(user)
    return {"id": user.id, "username": user.username, "email": user.email, "role": user.role}


@router.get("/dashboard/summary")
def dashboard_summary(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev_q = db.query(NetworkEvent)
    al_q = db.query(Alert).filter(Alert.is_suppressed == False)
    if start_time:
        ev_q = ev_q.filter(NetworkEvent.event_timestamp >= start_time)
        al_q = al_q.filter(Alert.created_at >= start_time)
    if end_time:
        ev_q = ev_q.filter(NetworkEvent.event_timestamp <= end_time)
        al_q = al_q.filter(Alert.created_at <= end_time)

    total_events = ev_q.count()
    total_alerts = al_q.count()
    open_alerts = al_q.filter(Alert.status.in_(["new", "investigating"])).count()
    demo_events = ev_q.filter(NetworkEvent.is_demo == True).count()

    sev_rows = al_q.with_entities(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    sev_names = {1: "Critical", 2: "High", 3: "Medium", 4: "Low", 5: "Informational"}
    alerts_by_severity = {sev_names.get(s, str(s)): c for s, c in sev_rows}

    sensors = db.query(Sensor).all()
    collectors = db.query(Collector).all()
    recent_alerts = al_q.order_by(Alert.created_at.desc()).limit(8).all()

    ml_setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_enabled").first()
    ml_enabled = (ml_setting.value.lower() == "true") if ml_setting else settings.ENABLE_ML_DETECTION

    latest_stats = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.source_engine == "suricata", NetworkEvent.event_type == "stats")
        .order_by(NetworkEvent.event_timestamp.desc())
        .first()
    )
    wire_packets_inspected = 0
    try:
        if latest_stats and isinstance(latest_stats.raw_event, dict):
            stats_obj = latest_stats.raw_event.get("stats") or {}
            cap_obj = stats_obj.get("capture") or {}
            dec_obj = stats_obj.get("decoder") or {}
            wire_packets_inspected = int(cap_obj.get("kernel_packets") or dec_obj.get("pkts") or 0)
    except Exception:
        wire_packets_inspected = 0

    return {
        "total_events": total_events,
        "wire_packets_inspected": wire_packets_inspected,
        "server_time_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
        "total_alerts": total_alerts,
        "open_alerts": open_alerts,
        "demo_mode": _is_demo_mode(db) or (demo_events > 0),
        "demo_events_count": demo_events,
        "alerts_by_severity": alerts_by_severity,
        "sensors": [
            {"id": s.id, "name": s.name, "status": s.status, "sensor_type": s.sensor_type, "environment": s.environment}
            for s in sensors
        ],
        "collectors": [
            {
                "id": c.id,
                "name": c.name,
                "engine": c.engine,
                "status": c.status,
                "events_ingested": c.events_ingested,
                "parse_errors": c.parse_errors,
            }
            for c in collectors
        ],
        "detection_status": {
            "suricata_collector": any(c.engine == "suricata" and c.status != "disabled" for c in collectors),
            "zeek_collector": any(c.engine == "zeek" and c.status != "disabled" for c in collectors),
            "ml_enabled": ml_enabled and MLInferenceService.is_model_available(),
        },
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "source_engine": a.source_engine,
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "protocol": a.protocol,
                "confidence_score": a.confidence_score,
                "is_demo": a.is_demo,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in recent_alerts
        ],
    }


@router.get("/analytics/protocols")
def analytics_protocols(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkEvent)
    if start_time:
        q = q.filter(NetworkEvent.event_timestamp >= start_time)
    if end_time:
        q = q.filter(NetworkEvent.event_timestamp <= end_time)

    proto_rows = q.with_entities(NetworkEvent.protocol, func.count(NetworkEvent.id)).group_by(NetworkEvent.protocol).all()
    app_rows = (
        q.filter(NetworkEvent.app_protocol.isnot(None))
        .with_entities(NetworkEvent.app_protocol, func.count(NetworkEvent.id))
        .group_by(NetworkEvent.app_protocol)
        .all()
    )
    return {
        "protocols": [{"name": p or "UNKNOWN", "count": c} for p, c in proto_rows],
        "app_protocols": [{"name": ap or "unknown", "count": c} for ap, c in app_rows],
    }


@router.get("/analytics/top-talkers")
def analytics_top_talkers(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkEvent)
    if start_time:
        q = q.filter(NetworkEvent.event_timestamp >= start_time)
    if end_time:
        q = q.filter(NetworkEvent.event_timestamp <= end_time)

    top_src = (
        q.filter(NetworkEvent.src_ip.isnot(None))
        .with_entities(NetworkEvent.src_ip, func.count(NetworkEvent.id).label("cnt"))
        .group_by(NetworkEvent.src_ip)
        .order_by(func.count(NetworkEvent.id).desc())
        .limit(10)
        .all()
    )
    top_dst = (
        q.filter(NetworkEvent.dest_ip.isnot(None))
        .with_entities(NetworkEvent.dest_ip, func.count(NetworkEvent.id).label("cnt"))
        .group_by(NetworkEvent.dest_ip)
        .order_by(func.count(NetworkEvent.id).desc())
        .limit(10)
        .all()
    )
    return {
        "top_sources": [{"ip": ip, "count": cnt} for ip, cnt in top_src],
        "top_destinations": [{"ip": ip, "count": cnt} for ip, cnt in top_dst],
    }


@router.get("/analytics/events-timeline")
def analytics_timeline(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkEvent)
    if start_time:
        q = q.filter(NetworkEvent.event_timestamp >= start_time)
    if end_time:
        q = q.filter(NetworkEvent.event_timestamp <= end_time)
    events = q.order_by(NetworkEvent.event_timestamp.asc()).limit(2000).all()

    buckets: dict[str, dict[str, int]] = {}
    for ev in events:
        ist_dt = _to_ist_dt(ev.event_timestamp)
        bkey = ist_dt.strftime("%Y-%m-%d %I:%M %p IST") if ist_dt else "unknown"
        if bkey not in buckets:
            buckets[bkey] = {"total": 0, "suricata": 0, "zeek": 0}
        buckets[bkey]["total"] += 1
        if ev.source_engine == "suricata":
            buckets[bkey]["suricata"] += 1
        elif ev.source_engine == "zeek":
            buckets[bkey]["zeek"] += 1

    return [{"bucket": k, **v} for k, v in sorted(buckets.items())]


@router.get("/analytics/engine-comparison")
def analytics_engine_comparison(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev_rows = db.query(NetworkEvent.source_engine, func.count(NetworkEvent.id)).group_by(NetworkEvent.source_engine).all()
    al_rows = db.query(Alert.source_engine, func.count(Alert.id)).group_by(Alert.source_engine).all()
    return {
        "events_by_engine": [{"engine": e, "count": c} for e, c in ev_rows],
        "alerts_by_engine": [{"engine": e, "count": c} for e, c in al_rows],
    }


@router.get("/events")
def list_events(
    source_engine: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[int] = None,
    src_ip: Optional[str] = None,
    dest_ip: Optional[str] = None,
    protocol: Optional[str] = None,
    q: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkEvent)
    if source_engine:
        query = query.filter(NetworkEvent.source_engine == source_engine)
    if event_type:
        query = query.filter(NetworkEvent.event_type == event_type)
    if severity:
        query = query.filter(NetworkEvent.severity == severity)
    if src_ip:
        query = query.filter(NetworkEvent.src_ip == src_ip)
    if dest_ip:
        query = query.filter(NetworkEvent.dest_ip == dest_ip)
    if protocol:
        query = query.filter(NetworkEvent.protocol == protocol.upper())
    if start_time:
        query = query.filter(NetworkEvent.event_timestamp >= start_time)
    if end_time:
        query = query.filter(NetworkEvent.event_timestamp <= end_time)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            or_(
                NetworkEvent.src_ip.ilike(like_q),
                NetworkEvent.dest_ip.ilike(like_q),
                NetworkEvent.signature.ilike(like_q),
                NetworkEvent.category.ilike(like_q),
                NetworkEvent.community_id.ilike(like_q),
            )
        )

    total = query.count()
    items = (
        query.order_by(NetworkEvent.event_timestamp.desc())
        .offset((page - 1) * limit)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "items": [
            {
                "id": e.id,
                "source_engine": e.source_engine,
                "event_type": e.event_type,
                "event_timestamp": e.event_timestamp.isoformat() if e.event_timestamp else None,
                "src_ip": e.src_ip,
                "src_port": e.src_port,
                "dest_ip": e.dest_ip,
                "dest_port": e.dest_port,
                "protocol": e.protocol,
                "app_protocol": e.app_protocol,
                "severity": e.severity,
                "signature": e.signature,
                "category": e.category,
                "community_id": e.community_id,
                "is_demo": e.is_demo,
            }
            for e in items
        ],
    }


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(NetworkEvent).filter(NetworkEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")
    return {
        "id": ev.id,
        "sensor_id": ev.sensor_id,
        "source_engine": ev.source_engine,
        "event_type": ev.event_type,
        "event_timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else None,
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dest_ip": ev.dest_ip,
        "dest_port": ev.dest_port,
        "protocol": ev.protocol,
        "app_protocol": ev.app_protocol,
        "severity": ev.severity,
        "signature": ev.signature,
        "category": ev.category,
        "community_id": ev.community_id,
        "is_demo": ev.is_demo,
        "raw_event": ev.raw_event,
    }


@router.get("/connections")
def list_connections(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    q: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkEvent).filter(NetworkEvent.event_type.in_(["conn", "flow"]))
    if q:
        like_q = f"%{q}%"
        query = query.filter(or_(NetworkEvent.src_ip.ilike(like_q), NetworkEvent.dest_ip.ilike(like_q)))
    total = query.count()
    items = query.order_by(NetworkEvent.event_timestamp.desc()).offset((page - 1) * limit).limit(limit).all()
    results = []
    for e in items:
        raw = e.raw_event or {}
        flow = raw.get("flow") or {}
        results.append({
            "id": e.id,
            "source_engine": e.source_engine,
            "event_timestamp": e.event_timestamp.isoformat() if e.event_timestamp else None,
            "src_ip": e.src_ip,
            "src_port": e.src_port,
            "dest_ip": e.dest_ip,
            "dest_port": e.dest_port,
            "protocol": e.protocol,
            "service": e.app_protocol,
            "duration": raw.get("duration") or flow.get("age"),
            "orig_bytes": raw.get("orig_bytes") or flow.get("bytes_toserver"),
            "resp_bytes": raw.get("resp_bytes") or flow.get("bytes_toclient"),
            "conn_state": raw.get("conn_state"),
            "community_id": e.community_id,
            "is_demo": e.is_demo,
        })
    return {"total": total, "page": page, "limit": limit, "items": results}


@router.get("/dns")
def list_dns_activity(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    q: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(NetworkEvent).filter(NetworkEvent.event_type == "dns")
    if q:
        like_q = f"%{q}%"
        query = query.filter(or_(NetworkEvent.src_ip.ilike(like_q), NetworkEvent.signature.ilike(like_q)))
    total = query.count()
    items = query.order_by(NetworkEvent.event_timestamp.desc()).offset((page - 1) * limit).limit(limit).all()
    results = []
    for e in items:
        raw = e.raw_event or {}
        sdns = raw.get("dns") or {}
        results.append({
            "id": e.id,
            "source_engine": e.source_engine,
            "event_timestamp": e.event_timestamp.isoformat() if e.event_timestamp else None,
            "src_ip": e.src_ip,
            "dest_ip": e.dest_ip,
            "query": raw.get("query") or sdns.get("rrname"),
            "qtype": raw.get("qtype_name") or sdns.get("rrtype"),
            "rcode": raw.get("rcode_name") or sdns.get("rcode"),
            "answers": raw.get("answers") or [],
            "is_demo": e.is_demo,
        })
    return {"total": total, "page": page, "limit": limit, "items": results}


@router.get("/alerts")
def list_alerts(
    status_filter: Optional[str] = Query(None, alias="status"),
    severity: Optional[int] = None,
    source_engine: Optional[str] = None,
    protocol: Optional[str] = None,
    q: Optional[str] = None,
    include_suppressed: bool = False,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)
    if not include_suppressed:
        query = query.filter(Alert.is_suppressed == False)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if severity:
        query = query.filter(Alert.severity == severity)
    if source_engine:
        query = query.filter(Alert.source_engine == source_engine)
    if protocol:
        query = query.filter(Alert.protocol == protocol.upper())
    if start_time:
        query = query.filter(Alert.created_at >= start_time)
    if end_time:
        query = query.filter(Alert.created_at <= end_time)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            or_(
                Alert.title.ilike(like_q),
                Alert.signature.ilike(like_q),
                Alert.src_ip.ilike(like_q),
                Alert.dest_ip.ilike(like_q),
            )
        )

    total = query.count()
    items = query.order_by(Alert.severity.asc(), Alert.created_at.desc()).offset((page - 1) * limit).limit(limit).all()
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "items": [
            {
                "id": a.id,
                "title": a.title,
                "description": a.description,
                "source_engine": a.source_engine,
                "severity": a.severity,
                "status": a.status,
                "src_ip": a.src_ip,
                "src_port": a.src_port,
                "dest_ip": a.dest_ip,
                "dest_port": a.dest_port,
                "protocol": a.protocol,
                "signature": a.signature,
                "category": a.category,
                "community_id": a.community_id,
                "confidence_score": a.confidence_score,
                "is_suppressed": a.is_suppressed,
                "is_demo": a.is_demo,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in items
        ],
    }


@router.get("/alerts/{alert_id}")
def get_alert_detail(
    alert_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "id": alert.id,
        "title": alert.title,
        "description": alert.description,
        "source_engine": alert.source_engine,
        "severity": alert.severity,
        "status": alert.status,
        "src_ip": alert.src_ip,
        "src_port": alert.src_port,
        "dest_ip": alert.dest_ip,
        "dest_port": alert.dest_port,
        "protocol": alert.protocol,
        "signature": alert.signature,
        "category": alert.category,
        "community_id": alert.community_id,
        "confidence_score": alert.confidence_score,
        "alert_metadata": alert.alert_metadata,
        "is_suppressed": alert.is_suppressed,
        "is_demo": alert.is_demo,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
        "evidence_events": [
            {
                "id": ev.id,
                "source_engine": ev.source_engine,
                "event_type": ev.event_type,
                "event_timestamp": ev.event_timestamp.isoformat() if ev.event_timestamp else None,
                "src_ip": ev.src_ip,
                "src_port": ev.src_port,
                "dest_ip": ev.dest_ip,
                "dest_port": ev.dest_port,
                "protocol": ev.protocol,
                "signature": ev.signature,
                "community_id": ev.community_id,
                "raw_event": ev.raw_event,
            }
            for ev in alert.events
        ],
        "status_history": [
            {
                "id": h.id,
                "username": h.username,
                "old_status": h.old_status,
                "new_status": h.new_status,
                "comment": h.comment,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in sorted(alert.history, key=lambda x: x.created_at, reverse=True)
        ],
        "notes": [
            {
                "id": n.id,
                "user_name": n.user_name,
                "note": n.note,
                "created_at": n.created_at.isoformat() if n.created_at else None,
            }
            for n in sorted(alert.notes, key=lambda x: x.created_at, reverse=True)
        ],
    }


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    old_status = alert.status
    alert.status = payload.status
    db.add(
        AlertStatusHistory(
            alert_id=alert.id,
            user_id=current_user.id,
            username=current_user.username,
            old_status=old_status,
            new_status=payload.status,
            comment=payload.comment,
        )
    )
    _log_audit(
        db,
        current_user,
        "alert_status_updated",
        f"alert:{alert.id}",
        {"old_status": old_status, "new_status": payload.status, "comment": payload.comment},
    )
    db.commit()
    return {"id": alert.id, "old_status": old_status, "status": alert.status}


@router.post("/alerts/{alert_id}/notes", status_code=201)
def add_alert_note(
    alert_id: str,
    payload: AnalystNoteCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    note = AnalystNote(
        alert_id=alert.id,
        user_id=current_user.id,
        user_name=current_user.username,
        note=payload.note,
    )
    db.add(note)
    _log_audit(db, current_user, "alert_note_added", f"alert:{alert.id}")
    db.commit()
    db.refresh(note)
    return {"id": note.id, "user_name": note.user_name, "note": note.note, "created_at": note.created_at.isoformat()}


@router.get("/allowlist")
def list_allowlist(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(AllowlistRule).filter(AllowlistRule.is_active == True).order_by(AllowlistRule.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "match_type": r.match_type,
            "match_value": r.match_value,
            "reason": r.reason,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rules
    ]


@router.post("/allowlist", status_code=201)
def create_allowlist_rule(
    payload: AllowlistCreate,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rule = AllowlistRule(
        match_type=payload.match_type,
        match_value=payload.match_value,
        reason=payload.reason,
        created_by=current_user.username,
    )
    db.add(rule)
    _log_audit(db, current_user, "allowlist_rule_created", f"{payload.match_type}:{payload.match_value}", {"reason": payload.reason})
    db.commit()
    db.refresh(rule)
    return {"id": rule.id, "match_type": rule.match_type, "match_value": rule.match_value, "reason": rule.reason}


@router.delete("/allowlist/{rule_id}")
def deactivate_allowlist_rule(
    rule_id: str,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rule = db.query(AllowlistRule).filter(AllowlistRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Allowlist rule not found")
    rule.is_active = False
    _log_audit(db, current_user, "allowlist_rule_removed", f"{rule.match_type}:{rule.match_value}")
    db.commit()
    return {"id": rule.id, "is_active": False}


@router.get("/rules")
def list_detection_rules(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rules = db.query(DetectionRuleMetadata).all()
    return [
        {
            "id": r.id,
            "rule_sid": r.rule_sid,
            "engine": r.engine,
            "name": r.name,
            "category": r.category,
            "severity": r.severity,
            "enabled": r.enabled,
        }
        for r in rules
    ]


@router.get("/sensors")
def list_sensors(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sensors = db.query(Sensor).all()
    return [
        {
            "id": s.id,
            "name": s.name,
            "hostname": s.hostname,
            "ip_address": s.ip_address,
            "sensor_type": s.sensor_type,
            "status": s.status,
            "environment": s.environment,
            "last_seen": s.last_seen.isoformat() if s.last_seen else None,
        }
        for s in sensors
    ]


@router.get("/collectors")
def list_collectors(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cols = db.query(Collector).all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "engine": c.engine,
            "log_format": c.log_format,
            "source_path": c.source_path,
            "last_offset": c.last_offset,
            "events_ingested": c.events_ingested,
            "parse_errors": c.parse_errors,
            "status": c.status,
            "last_error": c.last_error,
            "last_run_at": c.last_run_at.isoformat() if c.last_run_at else None,
        }
        for c in cols
    ]


@router.post("/collectors/poll")
def poll_collectors(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    res = IngestionService.poll_all_collectors(db, is_demo=False)
    _log_audit(db, current_user, "collectors_polled", "collectors", res)
    db.commit()
    if res.get("events_inserted", 0) > 0 or res.get("alerts_created", 0) > 0:
        ws_manager.broadcast_threadsafe(
            {
                "type": "telemetry_update",
                "events_inserted": res.get("events_inserted", 0),
                "alerts_created": res.get("alerts_created", 0),
                "ml_alerts_created": res.get("ml_alerts_created", 0),
                "timestamp_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
            }
        )
    return res


@router.post("/collectors/upload")
async def upload_log_file(
    engine: str = Form(..., pattern="^(suricata|zeek)$"),
    log_type: str = Form("conn"),
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read()
    content = raw_bytes.decode("utf-8", errors="replace")
    records, errors = FileCollectorService.parse_raw_content(content, engine=engine, log_type=log_type)
    sensor = db.query(Sensor).first()
    res = IngestionService.ingest_parsed_records(db, records, sensor_id=sensor.id if sensor else None, is_demo=False)
    res["parse_errors"] = errors[:20]
    res["parse_error_count"] = len(errors)
    _log_audit(db, current_user, "log_file_uploaded", file.filename or engine, {"engine": engine, **res})
    db.commit()
    return res


@router.post("/demo/ingest-sample")
def ingest_demo_samples(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.query(SystemSetting).filter(SystemSetting.key == "demo_mode").first()
    if row:
        row.value = "true"
    else:
        db.add(SystemSetting(key="demo_mode", value="true", description="Demo mode flag"))
    db.commit()
    res = IngestionService.ingest_demo_sample_data(db, username=current_user.username)
    return res


@router.delete("/demo/clear")
def clear_demo_samples(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    demo_alerts = db.query(Alert).filter(Alert.is_demo == True).all()
    alerts_deleted = len(demo_alerts)
    for al in demo_alerts:
        db.delete(al)
    events_deleted = db.query(NetworkEvent).filter(NetworkEvent.is_demo == True).delete(synchronize_session=False)
    row = db.query(SystemSetting).filter(SystemSetting.key == "demo_mode").first()
    if row:
        row.value = "false"
    _log_audit(db, current_user, "demo_data_cleared", "demo", {"events_deleted": events_deleted, "alerts_deleted": alerts_deleted})
    db.commit()
    return {"events_deleted": events_deleted, "alerts_deleted": alerts_deleted, "demo_mode": False}


@router.get("/ml/status")
def get_ml_status(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ml_setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_enabled").first()
    ml_enabled = (ml_setting.value.lower() == "true") if ml_setting else settings.ENABLE_ML_DETECTION
    active_model = db.query(MLModelVersion).filter(MLModelVersion.is_active == True).first()
    disk_meta = MLInferenceService.get_metadata()
    use_disk = bool(disk_meta.get("version"))
    return {
        "ml_enabled": ml_enabled,
        "model_installed": MLInferenceService.is_model_available(),
        "rf_installed": MLInferenceService.is_rf_available(),
        "active_model": {
            "id": active_model.id if active_model else None,
            "model_name": disk_meta.get("model_name") if use_disk else (active_model.model_name if active_model else None),
            "version": disk_meta.get("version") if use_disk else (active_model.version if active_model else None),
            "algorithm": disk_meta.get("algorithm") if use_disk else (active_model.algorithm if active_model else None),
            "dataset_name": disk_meta.get("dataset_name") if use_disk else (active_model.dataset_name if active_model else None),
            "features": disk_meta.get("features", []),
            "train_normal_samples": disk_meta.get("train_normal_samples"),
            "test_total_samples": disk_meta.get("test_total_samples"),
            "peak_ram_mb": disk_meta.get("peak_ram_mb"),
            "precision": disk_meta.get("metrics", {}).get("precision") if use_disk else (active_model.precision if active_model else None),
            "recall": disk_meta.get("metrics", {}).get("recall") if use_disk else (active_model.recall if active_model else None),
            "f1_score": disk_meta.get("metrics", {}).get("f1_score") if use_disk else (active_model.f1_score if active_model else None),
            "false_positive_rate": disk_meta.get("metrics", {}).get("false_positive_rate") if use_disk else (active_model.false_positive_rate if active_model else None),
            "metrics": disk_meta.get("metrics", {}) if use_disk else (active_model.metrics if active_model else {}),
            "supervised_summary": disk_meta.get("supervised_summary"),
            "trained_at": disk_meta.get("trained_at") if use_disk else (active_model.trained_at.isoformat() if active_model and active_model.trained_at else None),
        },
        "disclaimer": "ML anomaly detection identifies statistical flow deviations as investigation indicators, not guaranteed attack proof.",
    }


@router.get("/ml/comparison")
def get_ml_comparison(current_user: User = Depends(get_current_user)):
    comp = MLInferenceService.get_comparison_metrics()
    if not comp:
        return {"available": False, "message": "No model comparison metrics found on disk."}
    return {"available": True, **comp}


@router.get("/ml/anomalies")
def list_ml_anomalies(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Alert).filter(Alert.source_engine == "ml")
    total = query.count()
    items = query.order_by(Alert.created_at.desc()).offset((page - 1) * limit).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": a.id,
                "title": a.title,
                "description": a.description,
                "severity": a.severity,
                "status": a.status,
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "protocol": a.protocol,
                "confidence_score": a.confidence_score,
                "ml_explanation": (a.alert_metadata or {}).get("ml_explanation"),
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in items
        ],
    }


@router.post("/ml/toggle")
def toggle_ml_detection(
    payload: MLToggleRequest,
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.query(SystemSetting).filter(SystemSetting.key == "ml_enabled").first()
    val = "true" if payload.enabled else "false"
    if row:
        row.value = val
    else:
        db.add(SystemSetting(key="ml_enabled", value=val, description="ML detection toggle"))
    _log_audit(db, current_user, "ml_toggled", "ml_enabled", {"enabled": payload.enabled})
    db.commit()
    return {"ml_enabled": payload.enabled}


@router.get("/reports")
def list_reports(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(Report).order_by(Report.generated_at.desc()).limit(50).all()
    return [
        {
            "id": r.id,
            "title": r.title,
            "report_type": r.report_type,
            "format": r.format,
            "filters": r.filters,
            "content": r.content,
            "generated_by": r.generated_by,
            "generated_at": r.generated_at.isoformat() if r.generated_at else None,
        }
        for r in rows
    ]


@router.post("/reports/export")
def export_report(
    payload: ReportExportRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    data = build_report_payload(db, payload.report_type, payload.start_time, payload.end_time)
    record_generated_report(db, data, payload.format, current_user.username)
    _log_audit(db, current_user, "report_exported", payload.report_type, {"format": payload.format})
    db.commit()

    if payload.format == "csv":
        csv_text = export_report_csv(data)
        return Response(
            content=csv_text,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="nids_report_{payload.report_type}.csv"'},
        )
    if payload.format == "pdf":
        pdf_bytes = export_report_pdf(data)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="nids_report_{payload.report_type}.pdf"'},
        )
    return data


@router.get("/settings")
def get_settings(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(SystemSetting).all()
    return [{"key": r.key, "value": r.value, "description": r.description} for r in rows]


@router.patch("/settings")
def update_settings(
    payload: SettingsUpdate,
    current_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    for k, v in payload.settings.items():
        row = db.query(SystemSetting).filter(SystemSetting.key == k).first()
        if row:
            row.value = str(v)
        else:
            db.add(SystemSetting(key=k, value=str(v)))
    _log_audit(db, current_user, "settings_updated", "system_settings", payload.settings)
    db.commit()
    return {"updated": list(payload.settings.keys())}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": l.id,
            "username": l.username,
            "action": l.action,
            "target_resource": l.target_resource,
            "details": l.details,
            "created_at": l.created_at.isoformat() if l.created_at else None,
        }
        for l in logs
    ]


@router.get("/feeds/status")
def get_feeds_status(current_user: User = Depends(get_current_user)):
    return ThreatFeedService.get_status()


@router.post("/feeds/update")
def update_threat_feeds(
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return ThreatFeedService.update_all_feeds(db, username=current_user.username)


@router.post("/pcap/replay")
async def replay_pcap_file(
    file: UploadFile = File(...),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    fname = file.filename or "capture.pcap"
    if not fname.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, or .cap files are supported")
    raw_bytes = await file.read()
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty")
    if len(raw_bytes) > 50 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="PCAP file exceeds 50 MB limit")
    try:
        res = PcapReplayService.replay_pcap_bytes(db, fname, raw_bytes, username=current_user.username)
        await ws_manager.broadcast_async(
            {
                "type": "telemetry_update",
                "events_inserted": res.get("events_inserted", 0),
                "alerts_created": res.get("alerts_created", 0),
                "ml_alerts_created": res.get("ml_alerts_created", 0),
                "timestamp_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
            }
        )
        return res
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/sensors/live-status")
def get_ubuntu_live_status(current_user: User = Depends(get_current_user)):
    import subprocess
    feed_info = ThreatFeedService.get_status()
    try:
        chk = subprocess.run(
            ["wsl", "-d", "Ubuntu-NIDS", "--", "bash", "-lc", "pgrep -a 'Suricata|zeek' || true"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        out = chk.stdout.strip()
        suri_up = "suricata" in out.lower()
        zeek_up = "zeek" in out.lower()
        return {
            "ubuntu_nids_available": True,
            "suricata_live": suri_up,
            "zeek_live": zeek_up,
            "process_output": out,
            "active_signatures": feed_info["total_active_signatures"],
        }
    except Exception as exc:
        return {
            "ubuntu_nids_available": False,
            "suricata_live": False,
            "zeek_live": False,
            "process_output": str(exc),
            "active_signatures": feed_info["total_active_signatures"],
        }


@router.post("/sensors/restart-ubuntu")
def restart_ubuntu_sensors(
    interface: str = Query("eth0", pattern="^[a-zA-Z0-9._-]+$"),
    current_user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    import subprocess
    try:
        cmd = (
            "sed -i 's/\\r$//' /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/stop/stop_ubuntu_sensors.sh "
            "/mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/start/start_ubuntu_sensors.sh && "
            "bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/stop/stop_ubuntu_sensors.sh && "
            f"bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/start/start_ubuntu_sensors.sh {interface}"
        )
        res = subprocess.run(["wsl", "-d", "Ubuntu-NIDS", "--", "bash", "-lc", cmd], capture_output=True, text=True, timeout=20)
        _log_audit(db, current_user, "ubuntu_sensors_restarted", interface, {"returncode": res.returncode})
        db.commit()
        return {"ok": res.returncode == 0, "output": res.stdout or res.stderr}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/packets/live")
def list_live_packets(
    filter_mode: str = Query("all", pattern="^(all|known|unknown)$"),
    q: Optional[str] = None,
    limit: int = Query(80, ge=10, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return PacketOriginService.list_live_packets(db, filter_mode=filter_mode, q=q, limit=limit)


@router.websocket("/ws/live")
async def live_telemetry_websocket(
    websocket: WebSocket,
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    username = decode_token_username(token or "")
    if not username:
        await websocket.close(code=4401)
        return
    user = db.query(User).filter(User.username == username, User.is_active == True).first()
    if not user:
        await websocket.close(code=4401)
        return

    await ws_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "connected",
                "username": user.username,
                "timestamp_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
            }
        )
        while True:
            try:
                msg = await websocket.receive_text()
                if msg == "ping":
                    await websocket.send_json(
                        {
                            "type": "pong",
                            "timestamp_ist": datetime.now(IST_TZ).strftime("%Y-%m-%d %I:%M:%S %p IST"),
                        }
                    )
            except WebSocketDisconnect:
                break
    finally:
        ws_manager.disconnect(websocket)
