# SAP Commerce Cloud (yForms) — CVE-2026-120171 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **SAP Commerce Cloud** deployment is affected by **CVE-2026-120171** (`CVSS v3.1: 10.0`, Critical, configuration issue in `COM_CLOUD 2211-JDK21` yForms resulting in unintended external access).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| SAP Commerce Cloud (yForms) | `COM_CLOUD 2211-JDK21` (`< 2211.36-JDK21`) | `COM_CLOUD 2211.36-JDK21+` (December 2026 SAP Security Patch) |

## Usage
```bash
python3 plugins/sap_commerce_cloud/sap_commerce_cloud_cve_2026_120171_audit.py --target https://commerce.example.local
python3 plugins/sap_commerce_cloud/sap_commerce_cloud_cve_2026_120171_audit.py --target commerce.example.local --version "COM_CLOUD 2211-JDK21"
```
