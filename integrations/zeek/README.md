# Zeek 9.0 Integration Configuration Guide

## 1. Overview
Zeek analyzes network traffic and generates structured, domain-specific log files (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`, `weird.log`).

## 2. Enabling JSON Logging and Community ID
To output logs in JSON format with standard Community ID hashes for easy correlation with Suricata, add the following to `/usr/local/zeek/share/zeek/site/local.zeek` (or `/etc/zeek/local.zeek`):

```zeek
@load policy/protocols/conn/community-id-logging
redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
```

## 3. Supported Log Formats
The platform's parser automatically detects whether a Zeek log is in **TSV (tab-separated values with `#fields` header)** or **JSON lines** format, parsing timestamps and field metrics seamlessly.
