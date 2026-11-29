# D-Link R15 — CVE-2026-138165 Passive Firmware Audit

## Overview
Passive compliance plugin verifying whether a **D-Link R15** router runs firmware affected by **CVE-2026-138165** (CVSS 9.3, Critical).

## Affected & Fixed Versions
| Product | CVE | Affected Firmware | Remediation |
| :--- | :--- | :--- | :--- |
| D-Link R15 | CVE-2026-138165 | `<= 1.22` | `1.23+` / Restrict Management UI |

## Usage
```bash
python3 plugins/dlink_r15/dlink_r15_cve_2026_138165_audit.py --target http://192.168.0.1 --version 1.22
```
