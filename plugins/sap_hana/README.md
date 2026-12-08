# SAP HANA & Web Dispatcher EPP — CVE-2026-120172 / CVE-2026-120161 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether **SAP HANA** (`HDB 2.00`) or **SAP Web Dispatcher / EPP** deployments are affected by **CVE-2026-120172** (`CVSS v3.1: 9.1`, SAP HANA SQL network protocol handler memory corruption) and **CVE-2026-120161** (`CVSS v3.1: 9.0`, SAP Extended Passport Protocol processing library memory corruption).

## Affected & Fixed Versions
| Component | Affected Versions | Patched / Recommended Baseline |
| :--- | :--- | :--- |
| SAP HANA (`HDB`) | `HDB 2.00` (prior to Dec 2026 Security Note, `< 2.00.080`) | `HDB 2.00.080+` (December 2026 SAP Security Note) |
| SAP Web Dispatcher (`WEBDISP`) | `7.22_EXT`, `7.53`, `7.54`, `7.77`, `7.93` | December 2026 SAP Web Dispatcher / EPP Security Patch |
| SAP Content Server / XSA / EAS | `CONTSERV 7.53`, `XS_ADVANCED_RUNTIME 1.00`, `SAP_EXTENDED_APP_SERVICES 1` | December 2026 SAP Security Patch Day |

## Usage
```bash
python3 plugins/sap_hana/sap_hana_cve_2026_120172_audit.py --target https://hana.example.local
python3 plugins/sap_hana/sap_hana_cve_2026_120172_audit.py --target hana.example.local --version "HDB 2.00.079.00"
python3 plugins/sap_hana/sap_hana_cve_2026_120172_audit.py --target webdisp.example.local --version "SAP Web Dispatcher/7.93 pl 310"
```
