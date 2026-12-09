# Suricata 8.0 Integration Configuration Guide

## 1. Overview
Suricata produces JSON event logs (Extensible Event Format - EVE) containing signatures, flow statistics, anomaly alerts, and protocol transactions.

## 2. Recommended `suricata.yaml` Output Section
Ensure the `eve-log` block in `/etc/suricata/suricata.yaml` is configured as follows:

```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: /var/log/suricata/eve.json
      community-id: true
      community-id-seed: 0
      types:
        - alert:
            payload: yes
            payload-printable: yes
            metadata: yes
            tagged-packets: yes
        - anomaly:
            enabled: yes
        - http:
            extended: yes
        - dns:
            query: yes
            answer: yes
        - tls:
            extended: yes
        - flow
```

## 3. Sample Rule Configuration (`integrations/suricata/rules/custom.rules`)
```suricata
alert tcp any any -> any [80,443] (msg:"NIDS PLATFORM TEST - Suspicious HTTP Request"; flow:established,to_server; content:"/admin"; http_uri; classtype:web-application-activity; sid:1000001; rev:1;)
alert icmp any any -> any any (msg:"NIDS PLATFORM TEST - ICMP Echo Request Detected"; itype:8; classtype:misc-activity; sid:1000002; rev:1;)
```
