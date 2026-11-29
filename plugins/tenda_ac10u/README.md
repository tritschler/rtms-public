# Tenda AC10U — CVE-2026-138091, CVE-2026-138090 & CVE-2026-138082 Passive Firmware Audit

## Overview
Passive compliance plugin verifying whether a **Tenda AC10U** router runs firmware affected by **CVE-2026-138091** (CVSS 9.3, Critical), **CVE-2026-138090** (CVSS 9.3, Critical), and **CVE-2026-138082** (CVSS 9.3, Critical).

## Affected & Fixed Versions
| Product | CVE | Affected Firmware | Remediation |
| :--- | :--- | :--- | :--- |
| Tenda AC10U | CVE-2026-138091 | `<= 15.03.06.48` | `15.03.06.49+` / Restrict Web UI |
| Tenda AC10U | CVE-2026-138090 | `<= 15.03.06.48` | `15.03.06.49+` / Restrict Web UI |
| Tenda AC10U | CVE-2026-138082 | `<= 15.03.06.48` (`15.03.06.48_multi_TDE01`) | `15.03.06.49+` / Restrict Web UI |

## Usage
```bash
python3 plugins/tenda_ac10u/tenda_ac10u_cve_2026_138091_audit.py --target http://192.168.0.1 --version 15.03.06.48_multi_TDE01
```
