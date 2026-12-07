# Memphis — CVE-2026-145825 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Memphis** message broker instance is affected by **CVE-2026-145825** (`CVSS v4.0: 9.3`, Critical, hardcoded default root password fallback when `ROOT_PASSWORD` is unset).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| Memphis | `<= 1.4.4` | `> 1.4.4` (`1.4.5+`) + explicit strong `ROOT_PASSWORD` |

## Usage
```bash
python3 plugins/memphis/memphis_cve_2026_145825_audit.py --target http://memphis.example.local:9000
python3 plugins/memphis/memphis_cve_2026_145825_audit.py --target memphis.example.local --version 1.4.4
```
