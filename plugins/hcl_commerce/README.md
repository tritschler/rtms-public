# HCL Commerce — CVE-2026-140900 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **HCL Commerce** deployment is affected by **CVE-2026-140900** (`CVSS v3.1: 9.8`, Critical, affecting versions `8.0.0.0` through `8.0.4.30`, with potential denial of service, personal data disclosure, and unauthorized administrative operations).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| HCL Commerce | `8.0.0.0` through `8.0.4.30` | `8.0.4.31+` (or HCL Commerce `9.x`) |

## Usage
```bash
python3 plugins/hcl_commerce/hcl_commerce_cve_2026_140900_audit.py --target https://store.example.local
python3 plugins/hcl_commerce/hcl_commerce_cve_2026_140900_audit.py --target store.example.local --version 8.0.4.30
```
