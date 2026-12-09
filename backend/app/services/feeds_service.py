import json
import os
import httpx
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from app.core.config import BASE_DIR
from app.models.nids import DetectionRuleMetadata, SystemSetting, AuditLog

FEEDS_DIR = os.path.join(str(BASE_DIR), "integrations", "suricata", "rules", "feeds")
CUSTOM_RULES = os.path.join(str(BASE_DIR), "integrations", "suricata", "rules", "custom.rules")
COMBINED_RULES = os.path.join(str(BASE_DIR), "integrations", "suricata", "rules", "combined.rules")
FEED_META_FILE = os.path.join(FEEDS_DIR, "feed_status.json")

FEED_SOURCES = [
    {
        "id": "et_open_scan",
        "name": "ET Open — Network Scans & Recon",
        "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-scan.rules",
        "license": "BSD-3-Clause / ET Open Community",
        "type": "suricata_rules",
    },
    {
        "id": "et_open_dns",
        "name": "ET Open — DNS Threats & Tunneling",
        "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-dns.rules",
        "license": "BSD-3-Clause / ET Open Community",
        "type": "suricata_rules",
    },
    {
        "id": "et_open_icmp",
        "name": "ET Open — ICMP & Flood Rules",
        "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-icmp.rules",
        "license": "BSD-3-Clause / ET Open Community",
        "type": "suricata_rules",
    },
    {
        "id": "et_open_web",
        "name": "ET Open — Web Server Attacks",
        "url": "https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-web_server.rules",
        "license": "BSD-3-Clause / ET Open Community",
        "type": "suricata_rules",
    },
    {
        "id": "abuse_ja3",
        "name": "Abuse.ch SSLBL JA3 Fingerprints",
        "url": "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.rules",
        "license": "CC0 / Free Community Feed",
        "type": "suricata_rules",
    },
    {
        "id": "abuse_sslip",
        "name": "Abuse.ch SSLBL C2 IP Rules",
        "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.rules",
        "license": "CC0 / Free Community Feed",
        "type": "suricata_rules",
    },
    {
        "id": "abuse_feodo",
        "name": "Abuse.ch Feodo Tracker C2 IPs",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "license": "CC0 / Free Community Feed",
        "type": "ip_blocklist",
    },
]

FREE_EXTERNAL_SOURCES = [
    {"category": "IDS Rule Feeds", "name": "Proofpoint Emerging Threats Open", "url": "https://rules.emergingthreats.net/open/"},
    {"category": "Threat Intel Feeds", "name": "Abuse.ch SSL Blacklist (SSLBL)", "url": "https://sslbl.abuse.ch/"},
    {"category": "Threat Intel Feeds", "name": "Abuse.ch Feodo Tracker", "url": "https://feodotracker.abuse.ch/"},
    {"category": "Public PCAPs", "name": "Wireshark Sample Captures", "url": "https://wiki.wireshark.org/SampleCaptures"},
    {"category": "Public PCAPs", "name": "NETRESEC Public PCAP Repository", "url": "https://www.netresec.com/?page=PcapFiles"},
    {"category": "Public PCAPs", "name": "Stratosphere IPS Captures", "url": "https://www.stratosphereips.org/datasets-overview"},
    {"category": "ML Datasets", "name": "UNSW-NB15 Dataset", "url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset"},
    {"category": "ML Datasets", "name": "CIC-IDS2017 Dataset", "url": "https://www.unb.ca/cic/datasets/ids-2017.html"},
]


def _download_bytes(url: str, timeout: int = 35) -> bytes:
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        resp = client.get(url, headers={"User-Agent": "SentinelNIDS-FeedUpdater/1.0"})
        resp.raise_for_status()
        return resp.content


def _count_active_rules(rules_text: str) -> int:
    count = 0
    for ln in rules_text.splitlines():
        s = ln.strip()
        if s and not s.startswith("#") and s.startswith(("alert ", "drop ", "reject ", "pass ")):
            count += 1
    return count


class ThreatFeedService:
    """Downloads and compiles free Suricata rule feeds strictly inside D:\\Desktop\\Intelligent-NIDS-Platform."""

    @staticmethod
    def get_status() -> Dict[str, Any]:
        meta = {}
        if os.path.exists(FEED_META_FILE):
            try:
                with open(FEED_META_FILE, "r", encoding="utf-8") as f:
                    meta = json.load(f)
            except Exception:
                meta = {}
        active_rules_path = COMBINED_RULES if os.path.exists(COMBINED_RULES) else CUSTOM_RULES
        total_rules = 0
        if os.path.exists(active_rules_path):
            with open(active_rules_path, "r", encoding="utf-8", errors="replace") as f:
                total_rules = _count_active_rules(f.read())

        return {
            "active_rules_file": active_rules_path,
            "total_active_signatures": total_rules,
            "last_updated": meta.get("last_updated"),
            "feeds": meta.get("feeds", []),
            "free_external_sources": FREE_EXTERNAL_SOURCES,
        }

    @classmethod
    def update_all_feeds(cls, db: Session, username: str = "system") -> Dict[str, Any]:
        os.makedirs(FEEDS_DIR, exist_ok=True)
        combined_chunks: List[str] = []
        feed_results: List[Dict[str, Any]] = []

        if os.path.exists(CUSTOM_RULES):
            with open(CUSTOM_RULES, "r", encoding="utf-8", errors="replace") as f:
                custom_txt = f.read()
            combined_chunks.append("# === Local SentinelNIDS Custom Rules ===\n" + custom_txt)
            feed_results.append({"id": "custom_rules", "name": "SentinelNIDS Custom Rules", "status": "loaded", "rule_count": _count_active_rules(custom_txt)})

        for src in FEED_SOURCES:
            fid = src["id"]
            try:
                raw = _download_bytes(src["url"])
                extracted_txt = ""
                if src["type"] == "suricata_rules":
                    extracted_txt = raw.decode("utf-8", errors="replace")
                    with open(os.path.join(FEEDS_DIR, f"{fid}.rules"), "w", encoding="utf-8") as out:
                        out.write(extracted_txt)
                elif src["type"] == "ip_blocklist":
                    lines = [ln.strip() for ln in raw.decode("utf-8", errors="replace").splitlines() if ln.strip() and not ln.strip().startswith("#")]
                    gen_rules = []
                    for idx, ip in enumerate(lines, start=1):
                        if any(c.isdigit() for c in ip) and ("." in ip or ":" in ip):
                            gen_rules.append(
                                f'alert ip any any -> {ip} any (msg:"Abuse.ch Feodo Tracker Botnet C2 IP ({ip})"; classtype:trojan-activity; sid:{9100000 + idx}; rev:1;)'
                            )
                    extracted_txt = "\n".join(gen_rules)
                    with open(os.path.join(FEEDS_DIR, "feodo.rules"), "w", encoding="utf-8") as out:
                        out.write(extracted_txt)

                rcount = _count_active_rules(extracted_txt)
                combined_chunks.append(f"\n# === {src['name']} ===\n" + extracted_txt)
                feed_results.append({
                    "id": fid,
                    "name": src["name"],
                    "license": src["license"],
                    "status": "updated",
                    "rule_count": rcount,
                })
            except Exception as exc:
                feed_results.append({
                    "id": fid,
                    "name": src["name"],
                    "status": "error",
                    "error": str(exc),
                    "rule_count": 0,
                })

        combined_text = "\n".join(combined_chunks)
        with open(COMBINED_RULES, "w", encoding="utf-8") as cf:
            cf.write(combined_text)

        total_rules = _count_active_rules(combined_text)
        now_iso = datetime.now(timezone.utc).isoformat()
        meta = {"last_updated": now_iso, "total_active_signatures": total_rules, "feeds": feed_results}
        with open(FEED_META_FILE, "w", encoding="utf-8") as mf:
            json.dump(meta, mf, indent=2)

        # Record summary rule metadata entries for UI visibility
        for fr in feed_results:
            sid = f"FEED-{fr['id'].upper()}"
            existing = db.query(DetectionRuleMetadata).filter(DetectionRuleMetadata.rule_sid == sid).first()
            desc = f"{fr['name']} ({fr['rule_count']} active rules, status={fr['status']})"
            if existing:
                existing.name = desc[:255]
                existing.description = desc
            else:
                db.add(
                    DetectionRuleMetadata(
                        rule_sid=sid,
                        engine="suricata",
                        name=desc[:255],
                        category="Threat Intelligence Feed",
                        severity=2,
                        enabled=True,
                        description=desc,
                    )
                )

        setting = db.query(SystemSetting).filter(SystemSetting.key == "active_suricata_rules_count").first()
        if setting:
            setting.value = str(total_rules)
        else:
            db.add(SystemSetting(key="active_suricata_rules_count", value=str(total_rules), description="Total active Suricata signatures"))

        db.add(AuditLog(username=username, action="threat_feeds_updated", target_resource="integrations/suricata/rules/feeds", details=meta))
        db.commit()
        return meta
