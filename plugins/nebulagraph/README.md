# NebulaGraph — CVE-2026-145810 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **NebulaGraph** deployment is affected by **CVE-2026-145810** (`CVSS v4.0: 9.3`, Critical, missing authentication in the `metad` Thrift `MetaService`).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| NebulaGraph (`metad`) | `<= 3.8.0` | `> 3.8.0` (`3.8.1+`) + strict network isolation of port `9559/TCP` |

## Usage
```bash
python3 plugins/nebulagraph/nebulagraph_cve_2026_145810_audit.py --target http://nebula-metad.example.local:19559
python3 plugins/nebulagraph/nebulagraph_cve_2026_145810_audit.py --target nebula-metad.example.local --version 3.8.0
```
