# Mbed TLS — CVE-2026-10728 X.509 BasicConstraints Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **Mbed TLS** deployment, appliance, or local software build uses a version affected by **CVE-2026-10728** (`CVSS v4.0: 9.1 Critical`), an incorrect interpretation of the X.509 `BasicConstraints` extension when the `cA` Boolean field is omitted and `pathLenConstraint` is present.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Mbed TLS 3.x (LTS & legacy) | `CVE-2026-10728` | `<= 3.6.6` | `3.6.7+` |
| Mbed TLS 4.x | `CVE-2026-10728` | `4.0.0` – `4.1.0` | `4.1.1+` |

## Usage
```bash
python3 plugins/mbed_tls/mbed_tls_cve_2026_10728_audit.py --target gw.example.local --version 3.6.6
python3 plugins/mbed_tls/mbed_tls_cve_2026_10728_audit.py --target /path/to/mbedtls-project
```
