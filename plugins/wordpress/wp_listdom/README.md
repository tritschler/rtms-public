# WordPress Listdom — CVE-2026-126756 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **Listdom** (`listdom`) affected by **CVE-2026-126756** (`CVSS v3.1: 9.8`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Listdom (`listdom`) | `CVE-2026-126756` | `<= 6.4.0` | `6.4.1+` |

## Usage
```bash
python3 plugins/wordpress/wp_listdom/wp_listdom_cve_2026_126756_audit.py --target https://wp.example.com
python3 plugins/wordpress/wp_listdom/wp_listdom_cve_2026_126756_audit.py --target https://wp.example.com --version 6.4.0
```
