# XWiki Platform — CVE-2026-149710 Passive Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin for **XWiki Platform** covering **CVE-2026-149710** (`CVSS v4.0: 9.2 Critical`), a remote code execution vulnerability affecting the `Panels.EditTranslations` page.

## Vulnerability Context
XWiki Platform is a widely deployed open-source enterprise wiki and knowledge base server. **CVE-2026-149710** affects XWiki installations dating back to `1.1RC2` when multilanguage support is enabled and the `Panels.EditTranslations` panel is displayed, allowing an unauthenticated guest to trigger server-side code execution. Because XWiki servers frequently expose public or intranet-wide documentation portals, passive version auditing is an effective defensive control to prioritize upgrades across LTS and stable branches.

## Affected & Patched Versions
| Product / Branch | CVE | CVSS v4.0 | Affected Versions | Patched Version |
| :--- | :---: | :---: | :--- | :---: |
| XWiki Platform `16.10.x` LTS | `CVE-2026-149710` | `9.2` | `1.1RC2` – `16.10.17` (`< 16.10.18`) | `16.10.18` |
| XWiki Platform `17.10.x` LTS | `CVE-2026-149710` | `9.2` | `17.0.0` – `17.10.9` (`< 17.10.10`) | `17.10.10` |
| XWiki Platform `18.4.x` | `CVE-2026-149710` | `9.2` | `18.0.0` – `18.4.0` (`< 18.4.1`) | `18.4.1` |
| XWiki Platform `18.5.x+` | `CVE-2026-149710` | `9.2` | Pre-releases `< 18.5.0RC1` | `18.5.0RC1+` |

## Passive Audit Methodology
This plugin performs strictly read-only HTTP/HTTPS `GET` checks against standard XWiki metadata endpoints (`/xwiki/rest/`, `/rest/`, and public main page HTML metadata) or evaluates a supplied `--version` string. It never accesses `Panels.EditTranslations` with test inputs or modifies wiki content.

## Usage
```bash
python3 plugins/xwiki/xwiki_cve_2026_149710_audit.py --target https://wiki.example.local
python3 plugins/xwiki/xwiki_cve_2026_149710_audit.py --target https://wiki.example.local --version 17.10.9
```
