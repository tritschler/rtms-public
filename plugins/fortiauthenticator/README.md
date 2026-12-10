# Fortinet FortiAuthenticator — CVE-2026-149138 Passive Firmware Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Fortinet FortiAuthenticator** IAM/MFA appliance is affected by:
- **CVE-2026-149138** (`CVSS v3.1: 9.1`, Critical): Weak password recovery mechanism for forgotten password allowing unauthorized account access.

## Affected & Fixed Versions
| FortiAuthenticator Branch | Affected Versions | Patched Version |
| :--- | :--- | :--- |
| 6.6 | `6.6.0` through `6.6.11` | `>= 6.6.12` |
| 8.0 | `8.0.0` through `8.0.4` | `>= 8.0.5` |

## Usage
```bash
python3 plugins/fortiauthenticator/fortiauthenticator_cve_2026_149138_audit.py --target https://iam.example.local
python3 plugins/fortiauthenticator/fortiauthenticator_cve_2026_149138_audit.py --target iam.example.local --version 8.0.4
```
