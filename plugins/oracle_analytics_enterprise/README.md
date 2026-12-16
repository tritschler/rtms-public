# Oracle Hyperion, OBIEE & Hospitality OPERA 5 — CPU Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin covering **3 critical Oracle CPU vulnerabilities** (`CVSS v3.1: 9.0–9.9`) across **Oracle Hyperion Calculation Manager**, **Oracle Business Intelligence Enterprise Edition (OBIEE)**, and **Oracle Hospitality OPERA 5 Property Services**.

## Covered CVEs & Affected Versions
| Product (Component) | CVE | CVSS v3.1 | Affected Versions | Protocol / Exposure |
| :--- | :---: | :---: | :--- | :--- |
| Oracle Hyperion Calculation Manager (Rules) | `CVE-2026-127583` | `9.9` | `11.2.26` | HTTP, low-priv, Scope Changed |
| Oracle Business Intelligence Enterprise Edition (BI Platform Security) | `CVE-2026-127566` | `9.1` | `8.2.0.0.0`, `12.2.1.4.0`, `26.01.0.0.0` | TLS, unauthenticated |
| Oracle Hospitality OPERA 5 Property Services (Opera Servlet) | `CVE-2026-127581` | `9.0` | `5.6.27.0`–`5.6.27.9`, `5.6.28.0`–`5.6.28.3` | HTTP, low-priv, UI:R, Scope Changed |

## Usage
```bash
python3 plugins/oracle_analytics_enterprise/oracle_analytics_enterprise_cve_2026_127583_audit.py --target hyperion.example.local --version 11.2.26 --product hyperion
python3 plugins/oracle_analytics_enterprise/oracle_analytics_enterprise_cve_2026_127583_audit.py --target bi.example.local --version 12.2.1.4.0 --product obiee
python3 plugins/oracle_analytics_enterprise/oracle_analytics_enterprise_cve_2026_127583_audit.py --target opera.example.local --version 5.6.28.3 --product opera5
```
