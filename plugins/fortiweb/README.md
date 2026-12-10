# Fortinet FortiWeb — CVE-2026-142383 Passive Firmware Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Fortinet FortiWeb** Web Application Firewall appliance is affected by:
- **CVE-2026-142383** (`CVSS v3.1: 9.8`, Critical): Path traversal vulnerability allowing remote unauthenticated administrative authentication bypass.

## Affected & Fixed Versions
| FortiWeb Branch | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| 7.2 | `7.2.12` | `>= 7.2.13` |
| 7.4 | `7.4.10` through `7.4.12` | `>= 7.4.13` |
| 7.6 | `7.6.5` through `7.6.9` | `>= 7.6.10` |
| 8.0 | `8.0.2` through `8.0.5` | `>= 8.0.6` |

## Usage
```bash
python3 plugins/fortiweb/fortiweb_cve_2026_142383_audit.py --target https://waf.example.local:8443
python3 plugins/fortiweb/fortiweb_cve_2026_142383_audit.py --target waf.example.local --version 8.0.5
```
