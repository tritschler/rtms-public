# D-Link DIR-629 — CVE-2026-138199 Passive Firmware Audit

## Overview
Passive compliance plugin verifying whether a **D-Link DIR-629** router runs firmware affected by **CVE-2026-138199** (CVSS 9.4, Critical).

## Affected & Fixed Versions
| Product | CVE | Affected Firmware | Remediation |
| :--- | :--- | :--- | :--- |
| D-Link DIR-629 | CVE-2026-138199 | `<= 1.03.B01` (`1.03.B01 CN`) | `1.03.B02+` / Restrict Management UI |

## Usage
```bash
python3 plugins/dlink_dir629/dlink_dir629_cve_2026_138199_audit.py --target http://192.168.0.1 --version "1.03.B01 CN"
```
