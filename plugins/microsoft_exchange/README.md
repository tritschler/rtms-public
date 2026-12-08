# Microsoft Exchange Server — CVE-2026-145693 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Microsoft Exchange Server** deployment is affected by **CVE-2026-145693** (`CVSS v3.1: 9.3`, Critical, cross-site scripting / spoofing over a network).

## Affected & Fixed Versions
| Product | Affected Versions | Patched / Recommended Version |
| :--- | :--- | :--- |
| Microsoft Exchange Server 2016 | `CU1` through `CU23` (`15.1.x`) | Migrate to Exchange Server SE `> 15.02.2562.057` |
| Microsoft Exchange Server 2019 | `CU1` through `CU15` (`15.2.<2562`) | Apply December 2026 SU / upgrade to Exchange Server SE `> 15.02.2562.057` |
| Microsoft Exchange Server Subscription Edition | `<= 15.02.2562.057` | `> 15.02.2562.057` (`15.02.2562.058+`) |

## Usage
```bash
python3 plugins/microsoft_exchange/microsoft_exchange_cve_2026_145693_audit.py --target https://mail.example.local
python3 plugins/microsoft_exchange/microsoft_exchange_cve_2026_145693_audit.py --target mail.example.local --version 15.02.2562.057
```
