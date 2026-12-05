# ZohoCorp ManageEngine Applications Manager — CVE-2026-121827 Compliance Audit

## Overview
Passive, strictly read-only build compliance plugin verifying whether a **ZohoCorp ManageEngine Applications Manager** deployment is affected by **`CVE-2026-121827`** (`CVSS v3.1: 9.8 Critical`), a remote command execution flaw in the management socket affecting builds `182800` and below.

## Covered CVE & Affected Versions
| CVE | CVSS | Component | Affected Builds | Patched Baseline |
| :--- | :---: | :--- | :--- | :--- |
| `CVE-2026-121827` | 9.8 | Management Socket | `<= 182800` | `> 182800` (`182801+`) |

## Usage
```bash
python3 plugins/manageengine_appmanager/manageengine_appmanager_cve_2026_121827_audit.py --target https://appmanager.example.com:8443
python3 plugins/manageengine_appmanager/manageengine_appmanager_cve_2026_121827_audit.py --target https://appmanager.example.com:8443 --version 182800
```
