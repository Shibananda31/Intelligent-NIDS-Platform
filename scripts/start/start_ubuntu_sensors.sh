#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-eth0}"
ROOT="/mnt/d/Desktop/Intelligent-NIDS-Platform"
SURI_DIR="$ROOT/data/imports/suricata"
ZEEK_DIR="$ROOT/data/imports/zeek"

mkdir -p "$SURI_DIR" "$ZEEK_DIR"

echo "Starting Suricata 7.0.3 on authorized interface '$IFACE' -> $SURI_DIR/eve.json"
service suricata stop >/dev/null 2>&1 || true
rm -f /tmp/suricata_nids.pid
RULES_FILE="$ROOT/integrations/suricata/rules/combined.rules"
if [ ! -f "$RULES_FILE" ]; then
  RULES_FILE="$ROOT/integrations/suricata/rules/custom.rules"
fi
suricata -i "$IFACE" \
  --pidfile /tmp/suricata_nids.pid \
  -S "$RULES_FILE" \
  -k none \
  -l "$SURI_DIR" \
  --set outputs.1.eve-log.community-id=true \
  -D

echo "Starting Zeek 9.0.2 on authorized interface '$IFACE' -> $ZEEK_DIR/"
cd "$ZEEK_DIR"
setsid -f zeek -C -i "$IFACE" "$ROOT/integrations/zeek/scripts/local.zeek" </dev/null >/tmp/zeek_live.log 2>&1
sleep 1
pgrep -fo "zeek -C -i $IFACE" > /tmp/zeek_live.pid || true

echo "Sensors started. Verify with: ps aux | grep -E 'suricata|zeek'"
