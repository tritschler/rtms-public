# Question2Answer — Password Recovery Compliance Audit (`CVE-2026-151064`)

## Overview
Passive, strictly read-only version compliance plugin for **Question2Answer (Q2A)** covering **CVE-2026-151064** (`CVSS v4.0: 9.1 Critical`), a weak password recovery vulnerability affecting account recovery token handling.

## Covered CVE & Affected Versions
| Product | CVE | CVSS v4.0 | Affected Versions | Patched Baseline | Flaw Category |
| :--- | :---: | :---: | :--- | :---: | :--- |
| Question2Answer | `CVE-2026-151064` | `9.1` | `<= 1.8.8` (through `1.8.8`) | `1.8.9+` (or official upstream patch) | Weak password recovery token handling |

## Passive Audit Methodology
This plugin performs strictly read-only version evaluation from a supplied `--version` parameter, read-only local installation metadata (`qa-include/qa-base.php`, `VERSION.txt`), or passive HTTP/HTTPS `GET` inspection of public home page HTML and static asset tags (`qa-global.js?<ver>`, `qa-styles.css?<ver>`). It never interacts with password reset endpoints, submits forms, or modifies server state.

## Usage
```bash
python3 plugins/question2answer/question2answer_cve_2026_151064_audit.py --target https://qa.example.local
python3 plugins/question2answer/question2answer_cve_2026_151064_audit.py --target https://qa.example.local --version 1.8.8
python3 plugins/question2answer/question2answer_cve_2026_151064_audit.py --target /var/www/question2answer
```
