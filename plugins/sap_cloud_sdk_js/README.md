# SAP Cloud SDK for JavaScript OpenAPI Generator — CVE-2026-120166 Passive Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a Node.js/TypeScript project uses a vulnerable version of **`@sap-cloud-sdk/openapi-generator`** affected by **CVE-2026-120166** (`CVSS v3.1: 9.6`, Critical, code injection when processing OpenAPI specifications).

## Affected & Fixed Versions
| Package | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| `@sap-cloud-sdk/openapi-generator` | `>= 1.41.0` and `< 4.9.2` | `4.9.2+` |

## Usage
```bash
python3 plugins/sap_cloud_sdk_js/sap_cloud_sdk_js_cve_2026_120166_audit.py --target /path/to/project
python3 plugins/sap_cloud_sdk_js/sap_cloud_sdk_js_cve_2026_120166_audit.py --target build-host --version 4.9.1
```
