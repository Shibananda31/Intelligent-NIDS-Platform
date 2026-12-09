#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "[1/4] Updating apt and ensuring Suricata, tcpdump, PostgreSQL..."
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg2 tcpdump suricata postgresql

echo "[2/4] Adding official security:zeek repository for Ubuntu 24.04..."
curl -fsSL https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/Release.key | gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/security_zeek.gpg
echo "deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /" > /etc/apt/sources.list.d/security_zeek.list

echo "[3/4] Installing Zeek..."
apt-get update
apt-get install -y --no-install-recommends zeek-core
ln -sf /opt/zeek/bin/zeek /usr/local/bin/zeek

echo "[4/4] Verifying installed tool versions..."
suricata -V
zeek --version
psql --version
