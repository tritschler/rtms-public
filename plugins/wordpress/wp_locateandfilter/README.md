# WordPress LocateAndFilter — CVE-2026-116625 Passive Compliance Audit

## Overview
Passive version compliance audit for **LocateAndFilter** (`locateandfilter`) covering **CVE-2026-116625** (`CVSS v3.1: 9.8 Critical`), caused by missing authentication and input validation in all versions up to and including `1.7.1`.

## Affected & Patched Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| LocateAndFilter (`locateandfilter`) | `CVE-2026-116625` | `<= 1.7.1` | `1.7.2+` |

## Usage
```bash
python3 plugins/wordpress/wp_locateandfilter/wp_locateandfilter_cve_2026_116625_audit.py --target https://wp.example.local --version 1.7.1
```
