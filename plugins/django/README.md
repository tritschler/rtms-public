# Django — CVE-2026-132092 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Django** application is affected by **CVE-2026-132092** (`CVSS v4.0: 9.3`, Critical), an SQL injection vulnerability in `range` and `in` lookups involving aliases or key transforms containing percent signs.

## Affected & Fixed Versions
| Django Series | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| **6.1.x** | `CVE-2026-132092` | `6.1.0` to `< 6.1.4` | `6.1.4+` |
| **6.0.x** | `CVE-2026-132092` | `6.0.0` to `< 6.0.11` | `6.0.11+` |
| **5.2.x** | `CVE-2026-132092` | `5.2.0` to `< 5.2.20` | `5.2.20+` |
| **< 5.2.0 (EOL)** | `CVE-2026-132092` | Unsupported series (may be affected) | Upgrade to `5.2.20+` / `6.0.11+` / `6.1.4+` |

## Usage
```bash
python3 plugins/django/django_cve_2026_132092_audit.py --target https://app.example.com
python3 plugins/django/django_cve_2026_132092_audit.py --target https://app.example.com --version 6.1.3
```
