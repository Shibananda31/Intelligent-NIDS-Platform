import os
import sys
from datetime import datetime, timezone

import pandas as pd
from fastapi.testclient import TestClient

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "ml", "training"))

from app.main import app
from app.core.database import SessionLocal
from app.models.nids import NetworkEvent, Alert
from app.services.ingestion_service import IngestionService
from app.ml.inference import MLInferenceService, extract_features_from_event
from prepare_dataset import normalize_cic_label


def test_cic_label_normalization():
    assert normalize_cic_label("BENIGN") == "BENIGN"
    assert normalize_cic_label("  DoS Hulk ") == "DoS"
    assert normalize_cic_label("DDoS") == "DDoS"
    assert normalize_cic_label("PortScan") == "PortScan"
    assert normalize_cic_label("FTP-Patator") == "Brute Force"
    assert normalize_cic_label("Web Attack \ufffd XSS") == "Web Attack"


def test_extract_features_handles_missing_and_suricata_flow():
    ev_zeek = NetworkEvent(
        source_engine="zeek",
        event_type="conn",
        event_timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.5",
        src_port=51234,
        dest_ip="10.0.0.10",
        dest_port=80,
        protocol="TCP",
        raw_event={"duration": 2.0, "orig_bytes": 1000, "resp_bytes": 500, "orig_pkts": 10, "resp_pkts": 5},
    )
    feats = extract_features_from_event(ev_zeek)
    assert feats is not None
    assert feats["duration"] == 2.0
    assert feats["byte_rate"] == 750.0
    assert feats["pkt_rate"] == 7.5
    assert feats["fwd_pkt_len_mean"] == 100.0

    # Missing raw fields fall back safely without raising
    ev_suri = NetworkEvent(
        source_engine="suricata",
        event_type="flow",
        event_timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.5",
        dest_ip="10.0.0.10",
        protocol="UDP",
        raw_event={},
    )
    feats2 = extract_features_from_event(ev_suri)
    assert feats2 is not None
    assert feats2["duration"] == 0.0
    assert feats2["dest_port"] == 0.0


def test_dual_ml_inference_and_comparison_endpoints():
    assert MLInferenceService.is_model_available() is True
    assert MLInferenceService.is_rf_available() is True
    assert MLInferenceService.load_model() is True

    comp = MLInferenceService.get_comparison_metrics()
    assert comp["dataset_summary"]["dataset"] == "CIC-IDS2017"
    assert len(comp["unsupervised"]["unsupervised_comparison_20k"]) == 3
    assert len(comp["supervised"]["supervised_comparison"]) == 4

    with TestClient(app) as client:
        tok = client.post(
            "/api/v1/auth/login",
            data={"username": "admin", "password": "Admin@1234"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        r_st = client.get("/api/v1/ml/status", headers=headers)
        assert r_st.status_code == 200
        st = r_st.json()
        assert st["rf_installed"] is True
        assert st["active_model"]["version"] == "2.0.0"

        r_cmp = client.get("/api/v1/ml/comparison", headers=headers)
        assert r_cmp.status_code == 200
        assert r_cmp.json()["available"] is True


def test_ingestion_clips_overlong_signature_and_preserves_raw_event():
    long_uri = "/bootstrap/version.php?" + ("cmd=ABC123&" * 45)
    long_sig = f"HTTP GET {long_uri}"
    long_cat = "HTTP Activity - " + ("Detailed Category Segment " * 6)
    test_hash = "f" * 64
    assert len(long_sig) > 400
    assert len(long_cat) > 120

    rec = {
        "source_engine": "suricata",
        "event_type": "alert",
        "event_timestamp": datetime.now(timezone.utc),
        "src_ip": "10.0.0.45",
        "src_port": 56581,
        "dest_ip": "83.145.109.178",
        "dest_port": 80,
        "protocol": "TCP",
        "app_protocol": "http",
        "severity": 2,
        "signature": long_sig,
        "category": long_cat,
        "community_id": "1:yheeiTArhONX6HKrT2i82LNdrxw=" + ("X" * 90),
        "event_hash": test_hash,
        "raw_event": {"http": {"url": long_uri}, "signature": long_sig},
    }

    db = SessionLocal()
    try:
        db.query(NetworkEvent).filter(NetworkEvent.event_hash == test_hash).delete()
        db.commit()

        res = IngestionService.ingest_parsed_records(db, [rec], sensor_id=None, is_demo=False)
        assert res["events_inserted"] == 1

        ev = db.query(NetworkEvent).filter(NetworkEvent.event_hash == test_hash).first()
        assert ev is not None
        assert len(ev.signature) == 255
        assert ev.signature.endswith("...")
        assert len(ev.category) == 120
        assert len(ev.community_id) == 100
        assert ev.raw_event["signature"] == long_sig

        # Clean up test records so live DB remains clean
        db.query(Alert).filter(Alert.src_ip == "10.0.0.45", Alert.dest_ip == "83.145.109.178", Alert.src_port == 56581).delete()
        db.delete(ev)
        db.commit()
    finally:
        db.close()
