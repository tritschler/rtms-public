# Vite & `vite-plus` — CVE-2026-140097 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a **Vite** or **`vite-plus`** development server is affected by **CVE-2026-140097** (CVSS 9.1, Critical), an improper escaping flaw in virtual module identifier handling when the dev server is exposed over the network.

## Affected & Fixed Versions
| Package | CVE | Affected Versions | Remediation |
| :--- | :--- | :--- | :--- |
| `vite` | `CVE-2026-140097` | `4.0.0`–`< 6.4.6`, `7.0.0`–`< 7.3.8`, `8.0.0`–`< 8.1.7`, `8.2.0`–`< 8.2.5`, `8.3.0`–`< 8.3.7` | `6.4.6+`, `7.3.8+`, `8.1.7+`, `8.2.5+`, `8.3.7+` |
| `vite-plus` | `CVE-2026-140097` | `< 1.5.1` | `1.5.1+` |

## Usage
```bash
python3 plugins/vite/vite_cve_2026_140097_audit.py --target http://dev.example.local:5173 --version 6.4.5
python3 plugins/vite/vite_cve_2026_140097_audit.py --target http://dev.example.local:5173 --package vite-plus --version 1.5.0
```
