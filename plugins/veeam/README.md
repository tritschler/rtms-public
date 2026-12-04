# Veeam Backup & Replication & Veeam ONE — 8-CVE Critical Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a **Veeam Backup & Replication** or **Veeam ONE** deployment is affected by the **8 Critical CVEs** (`CVSS v4.0: 9.3–9.5`) published in December 2026.

## Covered CVEs & Affected Versions
| Product | CVE | CVSS | Affected Versions | Patched Version |
| :--- | :--- | :---: | :--- | :--- |
| **Veeam Backup & Replication** | `CVE-2026-108144` | 9.5 | `13.0` to `< 13.1.2` | `13.1.2+` |
| **Veeam Backup & Replication** | `CVE-2026-87904` | 9.4 | `12.x < 12.3.2.4934`, `13.0 < 13.1.2` | `12.3.2.4934+` / `13.1.2+` |
| **Veeam Backup & Replication** | `CVE-2026-108145` | 9.4 | `13.0` to `< 13.1.2` | `13.1.2+` |
| **Veeam Backup & Replication** | `CVE-2026-93025` | 9.4 | `12.x < 12.3.2.4934`, `13.0 < 13.1.2` | `12.3.2.4934+` / `13.1.2+` |
| **Veeam Backup & Replication** | `CVE-2026-93027` | 9.4 | `12.x < 12.3.2.4934`, `13.0 < 13.1.2` | `12.3.2.4934+` / `13.1.2+` |
| **Veeam Backup & Replication** | `CVE-2026-105479` | 9.3 | `13.0` to `< 13.1.2` | `13.1.2+` |
| **Veeam ONE** | `CVE-2026-107668` | 9.3 | `13.0` to `< 13.1.0.7940` | `13.1.0.7940+` |
| **Veeam ONE** | `CVE-2026-107670` | 9.3 | `13.0` to `< 13.1.0.7940` | `13.1.0.7940+` |

## Usage
```bash
python3 plugins/veeam/veeam_cve_2026_108144_audit.py --target https://vbr.example.local:9419
python3 plugins/veeam/veeam_cve_2026_108144_audit.py --target vbr.example.local --version 13.0.1.1071
python3 plugins/veeam/veeam_cve_2026_108144_audit.py --target veeamone.example.local --product one --version 13.0.0.5000
```
