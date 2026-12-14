# FusionPBX — Inbound Fax Hook Compliance Audit (`CVE-2026-151154`)

## Overview
Passive, strictly read-only version compliance plugin for **FusionPBX** covering **CVE-2026-151154** (`CVSS v4.0: 9.3 Critical`), an OS command injection vulnerability in the inbound fax hangup hook (`hangup_rx.lua`).

## Covered CVE & Affected Versions
| Product | CVE | CVSS v4.0 | Affected Versions | Patched Baseline | Flaw Category |
| :--- | :---: | :---: | :--- | :---: | :--- |
| FusionPBX | `CVE-2026-151154` | `9.3` | `<= 5.6.5` (through `5.6.5`) | `5.6.6+` (or official upstream patch) | OS command injection (`hangup_rx.lua`) |

## Passive Audit Methodology
This plugin performs strictly read-only version evaluation from a supplied `--version` parameter, read-only local installation metadata (`resources/classes/software.php`), or passive HTTP/HTTPS `GET` inspection of public login/root pages. It never interacts with SIP/fax endpoints, submits credentials, or modifies server state.

## Usage
```bash
python3 plugins/fusionpbx/fusionpbx_cve_2026_151154_audit.py --target https://pbx.example.local
python3 plugins/fusionpbx/fusionpbx_cve_2026_151154_audit.py --target https://pbx.example.local --version 5.6.5
python3 plugins/fusionpbx/fusionpbx_cve_2026_151154_audit.py --target /var/www/fusionpbx
```
