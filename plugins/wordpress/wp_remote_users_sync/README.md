# WordPress WP Remote Users Sync — CVE-2026-124997 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a WordPress installation running **WP Remote Users Sync** (`wp-remote-users-sync`) is affected by **CVE-2026-124997** (CVSS 9.8, Critical), a privilege escalation vulnerability caused by insufficient identity attestation during password synchronization.

## Affected & Fixed Versions
| Component | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| WP Remote Users Sync (`wp-remote-users-sync`) | `<= 2.3.0` | `2.3.1+` |

## Usage
```bash
python3 plugins/wordpress/wp_remote_users_sync/wp_remote_users_sync_cve_2026_124997_audit.py --target https://wp.example.local
```
