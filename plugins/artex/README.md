# ARTEX — CVE-2026-140365, CVE-2026-140422 & CVE-2026-145659 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether an **ARTEX** instance is affected by:
- **CVE-2026-145659** (`CVSS v4.0: 9.3`, Critical, IP pinning bypass allowing proxy-routed requests to skip approved-address checks)
- **CVE-2026-140365** (`CVSS v4.0: 9.2`, Critical, missing authentication rate-limiting and weak admin password policy)
- **CVE-2026-140422** (`CVSS v4.0: 9.2`, Critical, unauthenticated first-run initialization bypass)

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| ARTEX | `CVE-2026-140422` | `0.4.0` to `< 0.5.0` | `0.5.0+` |
| ARTEX | `CVE-2026-140365` | `0.4.0` to `< 0.5.1` | `0.5.1+` |
| ARTEX | `CVE-2026-145659` | `0.6.0` to `< 0.7.0` | `0.7.0+` |

## Usage
```bash
python3 plugins/artex/artex_cve_2026_140365_audit.py --target http://artex.example.local:8787
python3 plugins/artex/artex_cve_2026_140365_audit.py --target artex.example.local --version 0.6.2
```
