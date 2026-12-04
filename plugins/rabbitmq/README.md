# RabbitMQ (`rabbitmq-server`) — CVE-2026-144233 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **RabbitMQ** (`rabbitmq-server`) broker is affected by **CVE-2026-144233** (`CVSS v4.0: 9.1`, Critical), missing caller authentication on the management plugin's `/js/oidc-oauth/token-endpoint` OAuth2 proxy.

## Affected & Fixed Versions
| RabbitMQ Series | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| **4.2.x** | `CVE-2026-144233` | `4.2.9` to `< 4.2.13` | `4.2.13+` |
| **4.3.x** | `CVE-2026-144233` | `4.3.3` to `< 4.3.8` | `4.3.8+` |
| **4.4.x** | `CVE-2026-144233` | `4.4.0` to `< 4.4.1` | `4.4.1+` |

## Usage
```bash
python3 plugins/rabbitmq/rabbitmq_cve_2026_144233_audit.py --target http://mq.example.local:15672
python3 plugins/rabbitmq/rabbitmq_cve_2026_144233_audit.py --target mq.example.local --version 4.3.7
```
