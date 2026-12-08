# OpenBao — CVE-2026-104088 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **OpenBao** secrets management server is affected by **CVE-2026-104088** (`CVSS v4.0: 9.2`, Critical, missing operation type validation for non-HTTP requests in inline authentication and workflows).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| OpenBao | `< 2.6.2` | `2.6.2+` |

## Usage
```bash
python3 plugins/openbao/openbao_cve_2026_104088_audit.py --target https://openbao.example.local:8200
python3 plugins/openbao/openbao_cve_2026_104088_audit.py --target openbao.example.local --version 2.6.1
```
