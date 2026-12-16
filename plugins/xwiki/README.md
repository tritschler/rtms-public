# XWiki Platform & Pro Macros — Multi-CVE Critical Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin for **XWiki Platform** and **XWiki Pro Macros** covering **4 critical remote code execution vulnerabilities** (`CVSS v4.0: 9.2–9.3`):
- `CVE-2026-149710` (`CVSS 9.2`): `Panels.EditTranslations` remote code execution.
- `CVE-2026-152762` (`CVSS 9.3`): Children macro remote code execution.
- `CVE-2026-152679` (`CVSS 9.3`): WikiManager pages remote code execution.
- `CVE-2026-151668` (`CVSS 9.3`): XWiki Pro Macros Button macro remote code execution (optional extension).

## Affected & Patched Versions
| Product / Component | CVE | CVSS v4.0 | Affected Versions | Patched Version |
| :--- | :---: | :---: | :--- | :---: |
| XWiki Platform (`Panels.EditTranslations`) | `CVE-2026-149710` | `9.2` | `>= 1.1RC2` (`< 16.10.18`, `< 17.10.10`, `< 18.4.1`, `< 18.5.0RC1`) | `16.10.18` / `17.10.10` / `18.4.1` / `18.5.0RC1` |
| XWiki Platform (`Children` macro) | `CVE-2026-152762` | `9.3` | `16.10.6`–`16.10.17`, `17.3.0`–`17.10.8`, `18.0.0-rc-1`–`18.4.0` | `16.10.18` / `17.10.9` / `18.4.1` |
| XWiki Platform (`WikiManager`) | `CVE-2026-152679` | `9.3` | `5.3-milestone-2`–`16.10.17`, `17.0.0-rc-1`–`17.10.8`, `18.0.0-rc-1`–`18.3.x` | `16.10.18` / `17.10.9` / `18.4.0` |
| XWiki Pro Macros (optional extension) | `CVE-2026-151668` | `9.3` | `1.31.0`–`1.31.2` (`< 1.31.3`) | `1.31.3` |

## Passive Audit Methodology
This plugin performs strictly read-only HTTP/HTTPS `GET` checks against standard XWiki metadata endpoints (`/xwiki/rest/`, `/rest/`, and public main page HTML metadata) or evaluates supplied `--version` / `--pro-macros-version` strings. It never submits macro payloads, interacts with WikiManager pages, or modifies wiki content.

## Usage
```bash
python3 plugins/xwiki/xwiki_cve_2026_149710_audit.py --target https://wiki.example.local
python3 plugins/xwiki/xwiki_cve_2026_149710_audit.py --target https://wiki.example.local --version 17.10.8
python3 plugins/xwiki/xwiki_cve_2026_149710_audit.py --target https://wiki.example.local --version 18.4.1 --pro-macros-version 1.31.2
```
