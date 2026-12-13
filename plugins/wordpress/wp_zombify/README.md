# WordPress Zombify — CVE-2025-8387 Passive Compliance Audit

## Overview
Passive version compliance audit for **Zombify** (`zombify`) covering **CVE-2025-8387** (`CVSS v3.1: 9.8 Critical`), caused by missing file-type validation in `zf_createFileFromChunks` in all versions up to and including `1.7.5`.

## Affected & Patched Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Zombify (`zombify`) | `CVE-2025-8387` | `<= 1.7.5` | `1.7.6+` (or deactivate/remove if unpatched) |

## Usage
```bash
python3 plugins/wordpress/wp_zombify/wp_zombify_cve_2025_8387_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_zombify/wp_zombify_cve_2025_8387_audit.py --target https://wp.example.local --version 1.7.5
```
