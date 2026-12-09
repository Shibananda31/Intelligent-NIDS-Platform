import os
import tempfile
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db
from app.main import app
from app.services.seed_service import seed_initial_data


def _setup_test_client():
    tmp_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".cache", "tmp"))
    os.makedirs(tmp_dir, exist_ok=True)
    fd, db_path = tempfile.mkstemp(suffix=".db", dir=tmp_dir)
    os.close(fd)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    db = TestingSessionLocal()
    seed_initial_data(db)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), db_path, engine


def test_health_auth_demo_ingest_correlation_and_reports():
    client, db_path, test_engine = _setup_test_client()
    try:
        # 1. Health endpoint
        r_health = client.get("/api/health")
        assert r_health.status_code == 200
        assert r_health.json()["database"] == "connected"

        # 2. Auth login (admin)
        r_login = client.post("/api/v1/auth/login", data={"username": "admin", "password": "Admin@1234"})
        assert r_login.status_code == 200
        token = r_login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 3. Ingest sample Suricata & Zeek logs
        r_demo = client.post("/api/v1/demo/ingest-sample", headers=headers)
        assert r_demo.status_code == 200
        demo_data = r_demo.json()
        assert demo_data["events_inserted"] >= 10
        assert demo_data["alerts_created"] >= 4

        # 4. Duplicate ingestion skips duplicates cleanly
        r_demo_dup = client.post("/api/v1/demo/ingest-sample", headers=headers)
        assert r_demo_dup.status_code == 200
        assert r_demo_dup.json()["events_inserted"] == 0
        assert r_demo_dup.json()["duplicates_skipped"] >= 10

        # 5. Dashboard summary
        r_sum = client.get("/api/v1/dashboard/summary", headers=headers)
        assert r_sum.status_code == 200
        summary = r_sum.json()
        assert summary["total_events"] >= 10
        assert summary["demo_mode"] is True

        # 6. Unified events & alert details with correlation evidence
        r_alerts = client.get("/api/v1/alerts", headers=headers)
        assert r_alerts.status_code == 200
        alerts = r_alerts.json()["items"]
        assert len(alerts) >= 4
        correlated = [a for a in alerts if a["source_engine"] == "correlated"]
        assert len(correlated) >= 1

        alert_id = correlated[0]["id"]
        r_detail = client.get(f"/api/v1/alerts/{alert_id}", headers=headers)
        assert r_detail.status_code == 200
        assert len(r_detail.json()["evidence_events"]) >= 2

        # 7. Update alert status and add note
        r_patch = client.patch(
            f"/api/v1/alerts/{alert_id}/status",
            headers=headers,
            json={"status": "investigating", "comment": "Reviewing correlated HTTP + Suricata alert"},
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["status"] == "investigating"

        r_note = client.post(
            f"/api/v1/alerts/{alert_id}/notes",
            headers=headers,
            json={"note": "Verified against Zeek http.log URI."},
        )
        assert r_note.status_code == 201

        # 8. Export CSV & PDF reports
        r_csv = client.post("/api/v1/reports/export", headers=headers, json={"report_type": "summary", "format": "csv"})
        assert r_csv.status_code == 200
        assert "Intelligent NIDS Security Report" in r_csv.text

        r_pdf = client.post("/api/v1/reports/export", headers=headers, json={"report_type": "summary", "format": "pdf"})
        assert r_pdf.status_code == 200
        assert r_pdf.content.startswith(b"%PDF")

        # 8b. Live packet website origin listing
        r_pkts = client.get("/api/v1/packets/live?filter_mode=all&limit=50", headers=headers)
        assert r_pkts.status_code == 200
        pkts_json = r_pkts.json()
        assert pkts_json["total_inspected"] >= 10
        assert len(pkts_json["items"]) >= 10
        assert "website_name" in pkts_json["items"][0]

        # 9. Clear demo data switches cleanly to Live Sensor Mode
        r_clr = client.delete("/api/v1/demo/clear", headers=headers)
        assert r_clr.status_code == 200
        assert r_clr.json()["demo_mode"] is False
        assert r_clr.json()["events_deleted"] >= 10
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
        if os.path.exists(db_path):
            os.remove(db_path)
