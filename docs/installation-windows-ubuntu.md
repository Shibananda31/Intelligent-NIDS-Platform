# Installation & Deployment Guide (D: Drive Only — Windows 11 + Ubuntu 24.04 WSL2)

> **Storage Constraint:** All tools, environments, databases, Ubuntu WSL2 virtual disks, caches, and runtime logs in this guide live strictly inside **`D:\Desktop\Intelligent-NIDS-Platform\`**. Nothing is installed onto `C:\`.

---

## 1. Audited Machine Environment & Verified Tool Versions

| Component | Verified Value | Location |
| :--- | :--- | :--- |
| **OS** | Microsoft Windows 11 Home Single Language (Build 26300, 64-bit) | Host |
| **Python** | `Python 3.13.7` (`backend\.venv`) | `D:\Desktop\Intelligent-NIDS-Platform\backend\.venv` |
| **Node.js / npm** | `v26.13.1` / `12.0.2` | `D:\Desktop\Intelligent-NIDS-Platform\frontend` |
| **Ubuntu WSL2** | `Ubuntu 24.04 LTS` (`Ubuntu-NIDS`, Kernel `6.18.58.1-microsoft-standard-WSL2`) | `D:\Desktop\Intelligent-NIDS-Platform\.tools\ubuntu-wsl\ext4.vhdx` |
| **Suricata** | `7.0.3 RELEASE` (`apt install suricata`) | Inside `Ubuntu-NIDS` |
| **Zeek** | `9.0.2` (`security:zeek` OBS `zeek-core`) | Inside `Ubuntu-NIDS` |
| **PostgreSQL** | `16.15` (`postgresql-16`, `nids_db` on `127.0.0.1:5432`) | Inside `Ubuntu-NIDS` |

---

## 2. Automated Setup Commands

### Windows Host Setup (`D:` Drive Only)
```powershell
$Root = "D:\Desktop\Intelligent-NIDS-Platform"
powershell -ExecutionPolicy Bypass -File "$Root\scripts\setup\setup_windows.ps1"
```

### Ubuntu 24.04 Sensor & PostgreSQL Setup (Inside `Ubuntu-NIDS` on `D:`)
If recreating the Ubuntu environment from scratch on `D:`:
```powershell
# PowerShell on Windows (downloads rootfs to D: and imports strictly to D:)
$Root = "D:\Desktop\Intelligent-NIDS-Platform"
curl.exe -L -o "$Root\.cache\ubuntu-24.04-wsl.tar.gz" "https://cloud-images.ubuntu.com/wsl/releases/24.04/current/ubuntu-noble-wsl-amd64-24.04lts.rootfs.tar.gz"
wsl --import Ubuntu-NIDS "$Root\.tools\ubuntu-wsl" "$Root\.cache\ubuntu-24.04-wsl.tar.gz" --version 2

# Install Suricata 7.0.3, Zeek 9.0.2, tcpdump, and PostgreSQL 16 inside Ubuntu-NIDS
wsl -d Ubuntu-NIDS -- bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/setup/install_ubuntu_sensors.sh
# Configure PostgreSQL 16 nids_db + run controlled loopback PCAP verification
wsl -d Ubuntu-NIDS -- bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/setup/setup_ubuntu_pg_and_test.sh
```

### Run & Verify the Full Stack
```powershell
$Root = "D:\Desktop\Intelligent-NIDS-Platform"
powershell -ExecutionPolicy Bypass -File "$Root\scripts\start\start_all.ps1"
powershell -ExecutionPolicy Bypass -File "$Root\scripts\healthcheck\check_health.ps1"
```
- **Dashboard:** http://localhost:5173
- **API Docs:** http://127.0.0.1:8000/docs
- **Stop All Services:** `powershell -ExecutionPolicy Bypass -File "D:\Desktop\Intelligent-NIDS-Platform\scripts\stop\stop_all.ps1"`
