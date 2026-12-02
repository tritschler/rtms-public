# ZITADEL — CVE-2026-140409 & CVE-2026-140412 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **ZITADEL** IAM instance is affected by **CVE-2026-140409** (`CVSS v4.0: 9.1`, Critical, missing authentication in Login V2 internal server functions) and **CVE-2026-140412** (`CVSS v4.0: 9.1`, Critical, insufficient OIDC/SAML session verification in Login V2).

## Affected & Fixed Versions
| Product | CVEs | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| ZITADEL | `CVE-2026-140409`, `CVE-2026-140412` | `4.0.0` to `< 4.20.3` | `4.20.3+` |

## Usage
```bash
python3 plugins/zitadel/zitadel_cve_2026_140409_audit.py --target https://iam.example.com
python3 plugins/zitadel/zitadel_cve_2026_140409_audit.py --target https://iam.example.com --version 4.20.2
```
