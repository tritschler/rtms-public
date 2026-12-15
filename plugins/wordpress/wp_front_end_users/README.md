# WordPress Front End Users — CVE-2026-83529 Passive Compliance Audit

## Overview
Passive version compliance audit for **Front End Users** (`front-end-only-users`, vendor Rustaurius) covering **CVE-2026-83529** (`CVSS v3.1: 9.8 Critical`), a privilege escalation and account takeover vulnerability affecting all versions up to and including `3.2.35` due to insufficient user identity validation prior to updating user account details.

## Affected & Patched Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Front End Users (`front-end-only-users`) | `CVE-2026-83529` | `<= 3.2.35` | `3.2.36+` |

## Usage
```bash
python3 plugins/wordpress/wp_front_end_users/wp_front_end_users_cve_2026_83529_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_front_end_users/wp_front_end_users_cve_2026_83529_audit.py --target https://wp.example.local --version 3.2.35
python3 plugins/wordpress/wp_front_end_users/wp_front_end_users_cve_2026_83529_audit.py --target /var/www/html
```
