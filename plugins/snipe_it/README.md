# Snipe-IT — CVE-2026-145620 & CVE-2026-145627 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Snipe-IT** asset management instance is affected by **CVE-2026-145620** (`CVSS v4.0: 9.3`, Critical, stored cross-site scripting in uploaded-file gallery notes) and **CVE-2026-145627** (`CVSS v4.0: 9.3`, Critical, Custom CSS sanitizer bypass / CSS injection).

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Snipe-IT | `CVE-2026-145620` | `< 8.8.0` | `8.8.0+` |
| Snipe-IT | `CVE-2026-145627` | `8.7.0` to `< 8.8.0` | `8.8.0+` |

## Usage
```bash
python3 plugins/snipe_it/snipe_it_cve_2026_145620_audit.py --target https://assets.example.local
python3 plugins/snipe_it/snipe_it_cve_2026_145620_audit.py --target assets.example.local --version 8.7.2
```
