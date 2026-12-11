# WordPress Infocob CRM Forms — CVE-2026-130636 Passive Compliance Audit

## Overview
Passive version compliance audit for **Infocob CRM Forms** (`infocob-crm-forms`) covering **CVE-2026-130636** (`CVSS v3.1: 9.8 Critical`), caused by missing file-type validation during upload handling in all versions up to and including `2.7.0`.

## Affected & Patched Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Infocob CRM Forms (`infocob-crm-forms`) | `CVE-2026-130636` | `<= 2.7.0` | `2.7.1+` |

## Usage
```bash
python3 plugins/wordpress/wp_infocob_crm_forms/wp_infocob_crm_forms_cve_2026_130636_audit.py --target https://wp.example.local --version 2.7.0
```
