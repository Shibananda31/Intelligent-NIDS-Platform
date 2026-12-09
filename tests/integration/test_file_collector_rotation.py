import os
import sys
import tempfile

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.nids import Collector
from app.collectors.file_collector import FileCollectorService


def test_file_collector_incremental_and_rotation():
    tmp_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".cache", "tmp"))
    os.makedirs(tmp_dir, exist_ok=True)
    fd, db_path = tempfile.mkstemp(suffix=".db", dir=tmp_dir)
    os.close(fd)
    fd_log, log_path = tempfile.mkstemp(suffix=".json", dir=tmp_dir)
    os.close(fd_log)

    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = Session()
    try:
        with open(log_path, "w", encoding="utf-8") as f:
            f.write('{"timestamp":"2026-12-06T10:00:00Z","event_type":"flow","src_ip":"192.168.10.1","src_port":1111,"dest_ip":"192.168.10.2","dest_port":80,"proto":"TCP"}\n')

        col = Collector(name="test-eve", engine="suricata", log_format="eve_json", source_path=log_path)
        db.add(col)
        db.commit()

        recs1, errs1 = FileCollectorService.read_incremental(db, col)
        assert errs1 == 0
        assert len(recs1) == 1

        # Second read at EOF returns 0 new lines
        recs2, errs2 = FileCollectorService.read_incremental(db, col)
        assert errs2 == 0
        assert len(recs2) == 0

        # Simulate log rotation (shorter new file)
        with open(log_path, "w", encoding="utf-8") as f:
            f.write('{"timestamp":"2026-12-06T10:05:00Z","event_type":"dns","src_ip":"192.168.10.3","src_port":2222,"dest_ip":"192.168.10.2","dest_port":53,"proto":"UDP"}\n')

        recs3, errs3 = FileCollectorService.read_incremental(db, col)
        assert errs3 == 0
        assert len(recs3) == 1
        assert recs3[0]["event_type"] == "dns"
    finally:
        db.close()
        engine.dispose()
        for p in (db_path, log_path):
            if os.path.exists(p):
                os.remove(p)


def test_sample_zeek_tsv_file_parses():
    sample_tsv = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sample-data", "conn_tsv.log"))
    with open(sample_tsv, "r", encoding="utf-8") as f:
        recs, errs = FileCollectorService.parse_raw_content(f.read(), engine="zeek", log_type="conn")
    assert errs == []
    assert len(recs) == 2
    assert recs[0]["app_protocol"] == "http"
    assert recs[1]["app_protocol"] == "dns"
