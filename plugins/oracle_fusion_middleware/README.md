# Oracle Fusion Middleware — 11-CVE Critical CPU Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin for **Oracle Fusion Middleware** covering **11 critical Oracle CPU vulnerabilities** (`CVSS v3.1: 9.0–9.9`) across **Oracle Forms**, **Oracle Internet Directory (OID)**, **Oracle Managed File Transfer (MFT)**, **Oracle BPM Suite**, and **Oracle Service Delivery Platform (SDP)**.

## Covered CVEs & Affected Versions
| Component | CVE | CVSS v3.1 | Affected Versions | Protocol / Exposure |
| :--- | :---: | :---: | :--- | :--- |
| Oracle Forms (Forms Services) | `CVE-2026-127470` | `9.9` | `12.2.1.19.0`, `14.1.2.0.0` | HTTP, low-priv, Scope Changed |
| Oracle Forms (Forms Services) | `CVE-2026-127468` | `9.8` | `12.2.1.19.0`, `14.1.2.0.0` | HTTP, unauthenticated |
| Oracle Internet Directory (OID LDAP Server) | `CVE-2026-127463` | `9.8` | `12.2.1.4.0`, `14.1.2.1.0` | LDAP, unauthenticated |
| Oracle Internet Directory (OID LDAP Server) | `CVE-2026-127454` | `9.8` | `12.2.1.4.0`, `14.1.2.1.0` | LDAP, unauthenticated |
| Oracle Internet Directory (OID LDAP Server) | `CVE-2026-127451` | `9.8` | `12.2.1.4.0`, `14.1.2.1.0` | LDAP, unauthenticated |
| Oracle Internet Directory (OID LDAP Server) | `CVE-2026-127448` | `9.8` | `12.2.1.4.0`, `14.1.2.1.0` | LDAP, unauthenticated |
| Oracle Internet Directory (OID Replication Server) | `CVE-2026-127457` | `9.1` | `12.2.1.4.0`, `14.1.2.1.0` | LDAP, high-priv, Scope Changed |
| Oracle Managed File Transfer (MFT Runtime Server) | `CVE-2026-127438` | `9.8` | `12.2.1.4.0`, `14.1.2.0.0` | SOAP, unauthenticated |
| Oracle BPM Suite (Human Workflow) | `CVE-2026-127434` | `9.6` | `12.2.1.4.0`, `14.1.2.0.0` | SOAP, low-priv, Scope Changed |
| Oracle BPM Suite (BPM Composer) | `CVE-2026-127436` | `9.0` | `12.2.1.4.0`, `14.1.2.0.0` | Local, Scope Changed |
| Oracle Service Delivery Platform (Messaging Enabler) | `CVE-2026-127430` | `9.9` | `12.2.1.4.0`, `14.1.2.0.0` | T3 / IIOP, low-priv, Scope Changed |

## Usage
```bash
python3 plugins/oracle_fusion_middleware/oracle_fusion_middleware_cve_2026_127468_audit.py --target https://forms.example.local --version 12.2.1.19.0 --product forms
python3 plugins/oracle_fusion_middleware/oracle_fusion_middleware_cve_2026_127468_audit.py --target oid.example.local --version 14.1.2.1.0 --product oid
python3 plugins/oracle_fusion_middleware/oracle_fusion_middleware_cve_2026_127468_audit.py --target mft.example.local --version 12.2.1.4.0 --product mft
```
