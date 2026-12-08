# ONLYOFFICE Workspace — CVE-2026-142118 / CVE-2026-142119 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **ONLYOFFICE Workspace** instance is affected by **CVE-2026-142118** (`CVSS v3.1: 9.8`, shared default authentication token signing key) and **CVE-2026-142119** (`CVSS v3.1: 9.8`, missing ViewState integrity validation on Mono).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| ONLYOFFICE Workspace | `1.0` through `12.8.0` | `> 12.8.0` (`12.8.1+`) + rotate default signing / `machineKey` secrets |

## Usage
```bash
python3 plugins/onlyoffice_workspace/onlyoffice_workspace_cve_2026_142118_audit.py --target https://workspace.example.local
python3 plugins/onlyoffice_workspace/onlyoffice_workspace_cve_2026_142118_audit.py --target workspace.example.local --version 12.8.0
```
