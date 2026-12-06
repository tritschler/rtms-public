# WordPress Booknetic — CVE-2026-138480 Passive Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a WordPress site runs a version of **Booknetic** (`booknetic`) affected by **CVE-2026-138480** (`CVSS v3.1: 9.3`, Critical, SQL injection).

## Affected & Fixed Versions
| Plugin | Slug | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Booknetic | `booknetic` | `< 6.2.0` (`<= 6.1.x`) | `6.2.0+` |

## Usage
```bash
python3 plugins/wordpress/wp_booknetic/wp_booknetic_cve_2026_138480_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_booknetic/wp_booknetic_cve_2026_138480_audit.py --target wp.example.local --version 6.1.9
```
