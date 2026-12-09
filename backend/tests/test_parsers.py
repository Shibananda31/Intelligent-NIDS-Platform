from app.parsers.engine_parsers import SuricataParser, ZeekParser, ZeekTSVHeader, compute_community_id


def test_community_id_symmetry():
    cid_fwd = compute_community_id("198.51.100.45", 54321, "192.168.10.25", 80, "TCP")
    cid_rev = compute_community_id("192.168.10.25", 80, "198.51.100.45", 54321, "TCP")
    assert cid_fwd.startswith("1:")
    assert cid_fwd == cid_rev


def test_suricata_alert_parsing():
    line = '{"timestamp":"2026-12-06T10:15:02.120000+0000","event_type":"alert","src_ip":"198.51.100.45","src_port":54321,"dest_ip":"192.168.10.25","dest_port":80,"proto":"TCP","app_proto":"http","alert":{"signature":"ET HUNTING Test","category":"Web Application Attack","severity":1}}'
    rec, err = SuricataParser.parse_line(line)
    assert err is None
    assert rec is not None
    assert rec["source_engine"] == "suricata"
    assert rec["event_type"] == "alert"
    assert rec["severity"] == 1
    assert rec["signature"] == "ET HUNTING Test"
    assert rec["community_id"].startswith("1:")


def test_suricata_malformed_json_does_not_crash():
    rec, err = SuricataParser.parse_line("{bad json")
    assert rec is None
    assert err is not None and "Invalid Suricata JSON" in err


def test_zeek_json_parsing():
    line = '{"ts":"2026-12-06T10:15:02.115000Z","uid":"C1","id.orig_h":"198.51.100.45","id.orig_p":54321,"id.resp_h":"192.168.10.25","id.resp_p":80,"proto":"tcp","service":"http","duration":0.42}'
    rec, err = ZeekParser.parse_line(line, log_type="conn")
    assert err is None
    assert rec is not None
    assert rec["source_engine"] == "zeek"
    assert rec["event_type"] == "conn"
    assert rec["protocol"] == "TCP"
    assert rec["app_protocol"] == "http"


def test_zeek_tsv_parsing():
    lines = [
        "#separator \\x09",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration",
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval",
        "1765016102.115000\tCTSV1\t192.168.10.12\t50112\t192.168.10.25\t80\ttcp\thttp\t0.18",
    ]
    header = ZeekTSVHeader()
    parsed = []
    for ln in lines:
        rec, err = ZeekParser.parse_line(ln, log_type="conn", tsv_header=header)
        assert err is None
        if rec:
            parsed.append(rec)
    assert len(parsed) == 1
    assert parsed[0]["src_ip"] == "192.168.10.12"
    assert parsed[0]["dest_port"] == 80
    assert parsed[0]["app_protocol"] == "http"
