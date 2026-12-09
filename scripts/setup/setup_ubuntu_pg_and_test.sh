#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Configuring PostgreSQL 16 for Intelligent-NIDS-Platform..."
# Ensure PostgreSQL listens on 127.0.0.1 and accepts scram-sha-256 / md5 from localhost
PG_CONF="/etc/postgresql/16/main/postgresql.conf"
PG_HBA="/etc/postgresql/16/main/pg_hba.conf"
sed -i "s/^#\?listen_addresses.*/listen_addresses = '127.0.0.1,::1'/" "$PG_CONF"
if ! grep -q "nids_db" "$PG_HBA"; then
  echo "host    nids_db         nids_user       127.0.0.1/32            scram-sha-256" >> "$PG_HBA"
  echo "host    nids_db         nids_user       ::1/128                 scram-sha-256" >> "$PG_HBA"
fi

service postgresql restart

su - postgres -c "psql -tc \"SELECT 1 FROM pg_roles WHERE rolname='nids_user'\" | grep -q 1 || psql -c \"CREATE USER nids_user WITH PASSWORD 'nids_password';\""
su - postgres -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname='nids_db'\" | grep -q 1 || psql -c \"CREATE DATABASE nids_db OWNER nids_user;\""

echo "[2/4] Generating controlled localhost-only test capture (127.0.0.1)..."
mkdir -p /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/suricata
mkdir -p /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/zeek
rm -f /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/suricata/*
rm -f /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/zeek/*

python3 -m http.server 18080 --bind 127.0.0.1 >/dev/null 2>&1 &
HTTP_PID=$!
sleep 1

tcpdump -i lo -nn -w /tmp/lab_loopback.pcap "host 127.0.0.1" >/dev/null 2>&1 &
TCPDUMP_PID=$!
sleep 1

curl -s http://127.0.0.1:18080/ >/dev/null || true
curl -s http://127.0.0.1:18080/admin/login >/dev/null || true
ping -c 2 127.0.0.1 >/dev/null || true
sleep 1

kill $TCPDUMP_PID 2>/dev/null || true
kill $HTTP_PID 2>/dev/null || true
wait $TCPDUMP_PID 2>/dev/null || true

echo "[3/4] Running Suricata 7.0.3 offline against controlled loopback PCAP..."
suricata -r /tmp/lab_loopback.pcap \
  -S /mnt/d/Desktop/Intelligent-NIDS-Platform/integrations/suricata/rules/custom.rules \
  -k none \
  -l /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/suricata \
  --set outputs.1.eve-log.community-id=true >/tmp/suricata_run.log 2>&1 || true

echo "[4/4] Running Zeek 9.0.2 offline against controlled loopback PCAP..."
cd /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/zeek
zeek -Cr /tmp/lab_loopback.pcap /mnt/d/Desktop/Intelligent-NIDS-Platform/integrations/zeek/scripts/local.zeek

echo "=== Generated Real Sensor Logs ==="
ls -lh /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/suricata/
ls -lh /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/zeek/
echo "=== Suricata eve.json line count ==="
wc -l /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/suricata/eve.json || true
echo "=== Zeek conn.log preview ==="
head -n 3 /mnt/d/Desktop/Intelligent-NIDS-Platform/data/imports/zeek/conn.log || true
