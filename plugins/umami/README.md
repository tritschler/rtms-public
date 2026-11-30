# Umami — CVE-2026-138445 Passive Version Audit

## Overview
Passive compliance plugin verifying whether an **Umami** analytics instance is affected by **CVE-2026-138445** (CVSS 9.4, Critical), an SQL injection vulnerability in Reports API object filters.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Remediation |
| :--- | :--- | :--- | :--- |
| Umami | CVE-2026-138445 | `<= 3.5.0` | `3.5.1+` |

## Usage
```bash
python3 plugins/umami/umami_cve_2026_138445_audit.py --target https://analytics.example.local --version 3.5.0
```
