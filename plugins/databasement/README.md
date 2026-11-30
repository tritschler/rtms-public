# David-Crty Databasement — CVE-2026-138223 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a **David-Crty Databasement** instance is affected by **CVE-2026-138223** (CVSS 10.0, Critical), a template engine neutralization vulnerability in the Toast Notification Helper component.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| David-Crty Databasement | CVE-2026-138223 | `<= 1.7.12` | `1.7.13` |

## Usage
```bash
python3 plugins/databasement/databasement_cve_2026_138223_audit.py --target https://backups.example.local --version 1.7.12
```
