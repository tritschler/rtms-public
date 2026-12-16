# Oracle Database Server & Autonomous Database Serverless — CPU Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin for **Oracle Database Server** (`XML Database`, `Oracle Text`) and **Oracle Autonomous Database Serverless** (`ADBS Docker Image`) covering **3 critical Oracle CPU vulnerabilities** (`CVSS v3.1: 9.1–9.9`):
- `CVE-2026-127507` (`CVSS 9.8`): Oracle Database Server — XML Database (unauthenticated network exposure via HTTPS).
- `CVE-2026-127506` (`CVSS 9.9`): Oracle Database Server — Oracle Text (low-privileged `Create Session` via Oracle Net, Scope Changed).
- `CVE-2026-127505` (`CVSS 9.1`): Oracle Autonomous Database Serverless — ADBS Docker Image (high-privileged via Oracle Net, Scope Changed).

## Affected Versions
| Component | CVE | CVSS v3.1 | Affected Versions | Remediation |
| :--- | :---: | :---: | :--- | :--- |
| Oracle Database Server (XML Database) | `CVE-2026-127507` | `9.8` | `19.3`–`19.32`, `21.3`–`21.24`, `23.4.0`–`23.26.3` | Apply Oracle CPU Release Update (`19.33+` / `21.25+` / `23.26.4+`) |
| Oracle Database Server (Oracle Text) | `CVE-2026-127506` | `9.9` | `19.3`–`19.33`, `21.3`–`21.24`, `23.4.0`–`23.26.4` | Apply Oracle CPU Release Update (`19.34+` / `21.25+` / `23.26.5+`) |
| Oracle Autonomous Database Serverless (ADBS Docker Image) | `CVE-2026-127505` | `9.1` | `26.9.4.1-26ai`, `26.9.4.2` | Update ADBS Docker Image (`> 26.9.4.2`) |

## Usage
```bash
python3 plugins/oracle_database_cpu/oracle_database_cpu_cve_2026_127507_audit.py --target db01.example.local --version 19.32
python3 plugins/oracle_database_cpu/oracle_database_cpu_cve_2026_127507_audit.py --target db02.example.local --version 23.26.4
python3 plugins/oracle_database_cpu/oracle_database_cpu_cve_2026_127507_audit.py --target adbs01.example.local --version 26.9.4.2 --product adbs
```
