# WordPress ActivityPub — CVE-2026-131965 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **ActivityPub** (`activitypub`) affected by **CVE-2026-131965** (`CVSS v3.1: 9.8`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| ActivityPub (`activitypub`) | `CVE-2026-131965` | `8.0.0` to `< 9.4.4` | `9.4.4+` |

## Usage
```bash
python3 plugins/wordpress/wp_activitypub/wp_activitypub_cve_2026_131965_audit.py --target https://wp.example.com
python3 plugins/wordpress/wp_activitypub/wp_activitypub_cve_2026_131965_audit.py --target https://wp.example.com --version 9.4.3
```
