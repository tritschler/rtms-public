# Froxlor Server Management Panel — CVE-2026-147650 / CVE-2026-147652 / CVE-2026-147653 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Froxlor** server management panel instance is affected by three critical vulnerabilities fixed in **2.3.17**:
- **CVE-2026-147650** (`CVSS v4.0: 9.4`, Critical): Link-following / home directory containment bypass (`2.1.0` to `< 2.3.17`).
- **CVE-2026-147653** (`CVSS v4.0: 9.4`, Critical): Argument injection / privilege escalation (`2.0.24` to `< 2.3.17`).
- **CVE-2026-147652** (`CVSS v4.0: 9.2`, Critical): PHP code injection in installer (`2.2.0` to `< 2.3.17`).

## Affected & Fixed Versions
| Product | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| Froxlor | `2.0.24` to `< 2.3.17` (`2.1.0`+ for CVE-2026-147650, `2.2.0`+ for CVE-2026-147652) | `>= 2.3.17` |

## Usage
```bash
python3 plugins/froxlor/froxlor_cve_2026_147650_audit.py --target https://panel.example.local
python3 plugins/froxlor/froxlor_cve_2026_147650_audit.py --target panel.example.local --version 2.3.16
```
