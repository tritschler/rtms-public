# Python `certifi` — CVE-2026-144304 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a Python environment or project manifest uses a version of **`certifi`** affected by **CVE-2026-144304** (`CVSS v4.0: 9.1`, Critical), in which the root certificate bundle retained emSign root certificates whose intermediates were revoked after key compromise.

## Affected & Fixed Versions
| Package | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Python `certifi` | `CVE-2026-144304` | `2019.03.09` to `< 2026.10.18` | `2026.10.18+` |

## Usage
```bash
python3 plugins/python_certifi/python_certifi_cve_2026_144304_audit.py --target localhost
python3 plugins/python_certifi/python_certifi_cve_2026_144304_audit.py --target app.example.local --version 2025.8.3
python3 plugins/python_certifi/python_certifi_cve_2026_144304_audit.py --target /path/to/python/project
```
