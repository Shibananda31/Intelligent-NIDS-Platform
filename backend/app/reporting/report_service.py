import csv
import io
from datetime import datetime
from typing import Dict, Any, Optional
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.nids import NetworkEvent, Alert, MLModelVersion, Report


SEVERITY_LABELS = {1: "Critical", 2: "High", 3: "Medium", 4: "Low", 5: "Informational"}


def build_report_payload(
    db: Session,
    report_type: str = "summary",
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    ev_q = db.query(NetworkEvent)
    al_q = db.query(Alert)
    if start_time:
        ev_q = ev_q.filter(NetworkEvent.event_timestamp >= start_time)
        al_q = al_q.filter(Alert.created_at >= start_time)
    if end_time:
        ev_q = ev_q.filter(NetworkEvent.event_timestamp <= end_time)
        al_q = al_q.filter(Alert.created_at <= end_time)

    total_events = ev_q.count()
    total_alerts = al_q.count()

    sev_rows = al_q.with_entities(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all()
    severity_breakdown = {SEVERITY_LABELS.get(s, str(s)): c for s, c in sev_rows}

    engine_rows = ev_q.with_entities(NetworkEvent.source_engine, func.count(NetworkEvent.id)).group_by(NetworkEvent.source_engine).all()
    engine_breakdown = {eng: c for eng, c in engine_rows}

    proto_rows = ev_q.with_entities(NetworkEvent.protocol, func.count(NetworkEvent.id)).group_by(NetworkEvent.protocol).all()
    protocol_breakdown = {p or "UNKNOWN": c for p, c in proto_rows}

    top_src = (
        ev_q.filter(NetworkEvent.src_ip.isnot(None))
        .with_entities(NetworkEvent.src_ip, func.count(NetworkEvent.id).label("cnt"))
        .group_by(NetworkEvent.src_ip)
        .order_by(func.count(NetworkEvent.id).desc())
        .limit(10)
        .all()
    )

    alerts_list = al_q.order_by(Alert.created_at.desc()).limit(50).all()
    ml_model = db.query(MLModelVersion).filter(MLModelVersion.is_active == True).first()

    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "report_type": report_type,
        "filters": {
            "start_time": start_time.isoformat() if start_time else None,
            "end_time": end_time.isoformat() if end_time else None,
        },
        "summary": {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "severity_breakdown": severity_breakdown,
            "engine_breakdown": engine_breakdown,
            "protocol_breakdown": protocol_breakdown,
            "top_sources": [{"ip": ip, "count": cnt} for ip, cnt in top_src],
        },
        "ml_evaluation": {
            "model_name": ml_model.model_name if ml_model else "Not Installed",
            "version": ml_model.version if ml_model else None,
            "algorithm": ml_model.algorithm if ml_model else None,
            "dataset_name": ml_model.dataset_name if ml_model else None,
            "precision": ml_model.precision if ml_model else None,
            "recall": ml_model.recall if ml_model else None,
            "f1_score": ml_model.f1_score if ml_model else None,
            "false_positive_rate": ml_model.false_positive_rate if ml_model else None,
        },
        "alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": SEVERITY_LABELS.get(a.severity, str(a.severity)),
                "status": a.status,
                "source_engine": a.source_engine,
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "protocol": a.protocol,
                "confidence": a.confidence_score,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts_list
        ],
    }


def export_report_csv(payload: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Intelligent NIDS Security Report", f"Generated: {payload['generated_at']}"])
    writer.writerow(["Total Events", payload["summary"]["total_events"], "Total Alerts", payload["summary"]["total_alerts"]])
    writer.writerow([])
    writer.writerow(["Alert ID", "Title", "Severity", "Status", "Engine", "Source IP", "Dest IP", "Protocol", "Confidence", "Created At"])
    for a in payload["alerts"]:
        writer.writerow([
            a["id"], a["title"], a["severity"], a["status"], a["source_engine"],
            a["src_ip"], a["dest_ip"], a["protocol"], a["confidence"], a["created_at"],
        ])
    return buf.getvalue()


def export_report_pdf(payload: Dict[str, Any]) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    w = pdf.epw

    def add_line(text: str, height: int = 6):
        safe = text.encode("latin-1", "replace").decode("latin-1")
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(w, height, safe, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "B", 15)
    add_line("Intelligent NIDS Security Monitoring Report", 10)
    pdf.set_font("Helvetica", "", 10)
    add_line(f"Generated At: {payload['generated_at']}")
    add_line(f"Report Type: {payload['report_type']} | Filters: {payload['filters']}")
    pdf.ln(4)

    summary = payload["summary"]
    pdf.set_font("Helvetica", "B", 12)
    add_line("1. Executive Summary", 8)
    pdf.set_font("Helvetica", "", 10)
    add_line(f"Total Normalized Events: {summary['total_events']} | Total Security Alerts: {summary['total_alerts']}")
    add_line(f"Alerts by Severity: {summary['severity_breakdown']}")
    add_line(f"Events by Engine: {summary['engine_breakdown']}")
    add_line(f"Protocol Distribution: {summary['protocol_breakdown']}")
    pdf.ln(4)

    ml = payload["ml_evaluation"]
    pdf.set_font("Helvetica", "B", 12)
    add_line("2. ML Model Evaluation Summary", 8)
    pdf.set_font("Helvetica", "", 10)
    add_line(f"Model: {ml['model_name']} (v{ml['version']}) | Dataset: {ml['dataset_name']}")
    add_line(f"Precision: {ml['precision']} | Recall: {ml['recall']} | F1: {ml['f1_score']} | FPR: {ml['false_positive_rate']}")
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    add_line("3. Recent Alerts (Top 25)", 8)
    pdf.set_font("Helvetica", "", 9)
    for a in payload["alerts"][:25]:
        add_line(
            f"[{a['severity']}] ({a['status']}) {a['source_engine']} | {a['src_ip']} -> {a['dest_ip']} | {a['title'][:70]}",
            5,
        )

    return bytes(pdf.output())


def record_generated_report(db: Session, payload: Dict[str, Any], fmt: str, username: str) -> Report:
    rep = Report(
        title=f"NIDS {payload['report_type'].title()} Report ({fmt.upper()})",
        report_type=payload["report_type"],
        format=fmt,
        filters=payload["filters"],
        content=payload["summary"],
        generated_by=username,
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep
