#!/usr/bin/env bash
set -euo pipefail

if [ -f /tmp/suricata_nids.pid ]; then
  kill "$(cat /tmp/suricata_nids.pid)" 2>/dev/null || true
  rm -f /tmp/suricata_nids.pid
fi
pkill -f "[s]uricata -i" 2>/dev/null || true
if [ -f /tmp/zeek_live.pid ]; then
  kill "$(cat /tmp/zeek_live.pid)" 2>/dev/null || true
  rm -f /tmp/zeek_live.pid
fi
pkill -f "[z]eek -C -i" 2>/dev/null || true
sleep 2
echo "Stopped Ubuntu Suricata and Zeek background sensors."
