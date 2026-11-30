# D-Link Multi-Model Routers (DI-8100, R18, R95, DSL-2640B, DIR-X1860Z) — Passive Firmware Audit

## Overview
Passive compliance plugin verifying whether **D-Link DI-8100, R18, R95, DSL-2640B, and DIR-X1860Z** routers run firmware affected by **14 Critical CVEs** (`CVSS 9.3–10.0`).

## Affected & Fixed Versions
| Product | Target CVEs | Affected Firmware | Remediation |
| :--- | :--- | :--- | :--- |
| D-Link DI-8100 | CVE-2026-138391 | `<= 16.07.26A1` | `16.07.27+` / Restrict Management UI |
| D-Link R18 / R18 A1 | CVE-2026-138366, CVE-2026-138365, CVE-2026-138362, CVE-2026-138361 | `<= 1.20.B01` | `1.21+` / Restrict Management UI |
| D-Link R95 | CVE-2026-138355, CVE-2026-138227, CVE-2026-138226, CVE-2026-138225 | `<= 1.04B04Beta` | `1.05+` / Restrict Management UI |
| D-Link DSL-2640B | CVE-2026-138290, CVE-2026-138288, CVE-2026-138287 | `<= 3.0.6.0.41` | `3.0.6.0.42+` / Restrict Management UI |
| D-Link DIR-X1860Z | CVE-2026-138279, CVE-2026-138278 | `<= 1.0.7.260821.161908` | `1.0.8+` / Restrict Management UI |

## Usage
```bash
python3 plugins/dlink_routers/dlink_routers_cve_2026_138391_audit.py --target http://192.168.0.1 --version "DI-8100 16.07.26A1"
```
