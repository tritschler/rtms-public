# Ghost CMS — CVE-2026-140406 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Ghost CMS** deployment is affected by **CVE-2026-140406** (`CVSS v4.0: 9.2`, Critical), a brute-force protection bypass allowing concurrent requests to exceed configured attempt limits.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Ghost CMS | `CVE-2026-140406` | `1.0.0-alpha.8` to `< 6.76.0` | `6.76.0+` |

## Usage
```bash
python3 plugins/ghost/ghost_cve_2026_140406_audit.py --target https://blog.example.com
python3 plugins/ghost/ghost_cve_2026_140406_audit.py --target https://blog.example.com --version 6.75.0
```
