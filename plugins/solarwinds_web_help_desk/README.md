# SolarWinds Web Help Desk — CVE-2026-28333 & CVE-2026-28334 Passive Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin for **SolarWinds Web Help Desk (WHD)** covering two critical remote code execution vulnerabilities: **CVE-2026-28333** (`CVSS v3.1: 9.9 Critical`) and **CVE-2026-28334** (`CVSS v3.1: 9.1 Critical`).

## Vulnerability Context
SolarWinds Web Help Desk is a widely deployed enterprise IT service management (ITSM) and ticketing platform commonly exposed on internal corporate networks or perimeter portals. Both **CVE-2026-28333** (requiring user authentication) and **CVE-2026-28334** (requiring administrative authentication) stem from improper input handling that can result in remote code execution on the host server. Because ITSM servers centralize privileged IT workflows and asset records, rapid passive patch-level verification is essential to identify unpatched deployments before remediation windows close.

## Affected & Patched Versions
| Product | CVE | CVSS v3.1 | Affected Versions | Patched Baseline |
| :--- | :---: | :---: | :--- | :---: |
| SolarWinds Web Help Desk | `CVE-2026-28333` | `9.9` | `<= 2026.2.1` *(including legacy `12.x`)* | `> 2026.2.1` (`2026.2.2+` / vendor patch) |
| SolarWinds Web Help Desk | `CVE-2026-28334` | `9.1` | `<= 2026.2.1` *(verify against vendor advisory)* | `> 2026.2.1` (`2026.2.2+` / vendor patch) |

## Passive Audit Methodology
This plugin performs strictly non-destructive HTTP/HTTPS `GET` inspection of public Web Help Desk landing/login metadata (or evaluates an inventory-supplied `--version` string) to compare the reported release against the patched threshold. It never authenticates, submits forms, or transmits test payloads.

## Usage
```bash
python3 plugins/solarwinds_web_help_desk/solarwinds_web_help_desk_cve_2026_28333_audit.py --target https://helpdesk.example.local:8443
python3 plugins/solarwinds_web_help_desk/solarwinds_web_help_desk_cve_2026_28333_audit.py --target https://helpdesk.example.local:8443 --version 2026.2.1
```
