# WordPress WP Event Aggregator — CVE-2026-141455 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **WP Event Aggregator** (`wp-event-aggregator`) affected by **CVE-2026-141455** (`CVSS v3.1: 9.8`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| WP Event Aggregator (`wp-event-aggregator`) | `CVE-2026-141455` | `<= 1.9.5` | `1.9.6+` |

## Usage
```bash
python3 plugins/wordpress/wp_event_aggregator/wp_event_aggregator_cve_2026_141455_audit.py --target https://wp.example.com
python3 plugins/wordpress/wp_event_aggregator/wp_event_aggregator_cve_2026_141455_audit.py --target https://wp.example.com --version 1.9.5
```
