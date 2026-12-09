# System Architecture & System Design

## 1. High-Level Architecture Overview

```mermaid
flowchart TD
    subgraph Network Layer [Monitored Network Traffic]
        TRAFFIC[Authorized Network Interface / PCAP / Lab Traffic]
    end

    subgraph Sensor Stack [Linux / Docker / WSL2 Environment]
        SURICATA[Suricata 8.0 IDS/NSM Engine]
        ZEEK[Zeek 9.0 Network Analyzer]
        EVE_LOG[(eve.json Log File)]
        ZEEK_LOGS[(Zeek TSV / JSON Logs: conn, dns, http, ssl, notice)]
    end

    subgraph Platform Backend [Python / FastAPI Services]
        TAILER[File Collectors & Log Tailer Service]
        PARSER[Parser Engine - Suricata EVE & Zeek Parsers]
        NORM[Event Normalizer & Community ID Calculator]
        CORRELATOR[Correlation Engine - Session & 5-Tuple Matcher]
        ML_ENGINE[ML Inference Engine - Isolation Forest Anomaly Detection]
        API_SERVER[FastAPI REST API Server]
        DEMO_INJECTOR[Demo Mode Sample Data Injector]
    end

    subgraph Storage [Persistent Storage]
        POSTGRES[(PostgreSQL Database)]
    end

    subgraph Web Frontend [React + TypeScript Dashboard]
        UI[SOC Analyst Web UI - Vite + React + Tailwind + Recharts]
    end

    TRAFFIC --> SURICATA
    TRAFFIC --> ZEEK

    SURICATA -->|Outputs| EVE_LOG
    ZEEK -->|Outputs| ZEEK_LOGS

    EVE_LOG --> TAILER
    ZEEK_LOGS --> TAILER

    DEMO_INJECTOR -->|Inject sample events| NORM
    TAILER --> PARSER
    PARSER --> NORM
    NORM --> CORRELATOR
    NORM --> ML_ENGINE
    CORRELATOR --> POSTGRES
    ML_ENGINE --> POSTGRES
    NORM --> POSTGRES

    API_SERVER <--> POSTGRES
    UI <-->|REST APIs / JSON| API_SERVER
```

## 2. Windows 11 + Ubuntu Deployment Arrangement

```mermaid
flowchart LR
    subgraph Host [Windows 11 Host Platform]
        WIN_APP[Platform Web Server & DB: FastAPI + React UI + PostgreSQL]
        BROWSER[Web Browser: http://localhost:5173]
    end

    subgraph Guest [Ubuntu Linux Environment (WSL2 / VM / Docker)]
        LINUX_SENSORS[Suricata + Zeek Sensor Services]
        SHARED_LOGS[(Shared Mounted Directory / Output Pipe: d:/Desktop/Intelligent-NIDS-Platform/data/)]
    end

    LINUX_SENSORS -->|Writes EVE & Zeek logs| SHARED_LOGS
    SHARED_LOGS -->|Ingested by| WIN_APP
    BROWSER --> WIN_APP
```

- **Sensors (Suricata & Zeek):** Standard Linux package build running inside WSL2 / Ubuntu VM or Docker Desktop container.
- **Application Core (FastAPI Backend + React Frontend + PostgreSQL DB):** Executed on Windows 11 host (or Docker Desktop containers) accessing shared log paths under `D:\Desktop\Intelligent-NIDS-Platform\data\`.
- **Demo Mode:** Fully self-contained mode using pure Python injectors that require zero external sensor binaries, ensuring 100% testability on any Windows system.
