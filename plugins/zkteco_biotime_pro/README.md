# ZKTeco BioTime Pro — 2-CVE Critical Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a **ZKTeco BioTime Pro** deployment is affected by **`CVE-2026-118323`** and **`CVE-2026-118325`** (`CVSS v4.0: 9.3 Critical`), covering OS command injection in the language-management endpoint and hard-coded cryptographic key/IV usage in password reset token validation.

## Covered CVEs & Affected Versions
| CVE | CVSS | Component | Affected Versions | Patched Baseline |
| :--- | :---: | :--- | :--- | :--- |
| `CVE-2026-118323` | 9.3 | Language-Management Endpoint (OS Command Injection) | `< 2.0.2` | `2.0.2+` |
| `CVE-2026-118325` | 9.3 | Password Reset Token Validation (Hard-Coded Key/IV) | `< 2.0.2` | `2.0.2+` |

## Usage
```bash
python3 plugins/zkteco_biotime_pro/zkteco_biotime_pro_cve_2026_118323_audit.py --target http://biotime.example.com:8081
python3 plugins/zkteco_biotime_pro/zkteco_biotime_pro_cve_2026_118323_audit.py --target http://biotime.example.com:8081 --version 2.0.1
```
