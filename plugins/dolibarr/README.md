# Dolibarr ERP CRM — CVE-2026-142691 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Dolibarr ERP CRM** deployment is affected by **CVE-2026-142691** (`CVSS v4.0: 9.2`, Critical), an authentication bypass and path traversal flaw in `htdocs/dav/fileserver.php` when `DAV_ALLOW_PUBLIC_DIR` is enabled.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Dolibarr ERP CRM | `CVE-2026-142691` | `8.0.0` through `24.0.4` | `24.0.5+` |

## Usage
```bash
python3 plugins/dolibarr/dolibarr_cve_2026_142691_audit.py --target https://erp.example.com
python3 plugins/dolibarr/dolibarr_cve_2026_142691_audit.py --target https://erp.example.com --version 24.0.4
```
