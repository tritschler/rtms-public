# WordPress Quiz And Survey Master — CVE-2026-141056 Passive Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a WordPress site runs a version of **ExpressTech Quiz And Survey Master** (`quiz-master-next`) affected by **CVE-2026-141056** (`CVSS v3.1: 9.8`, Critical, deserialization of untrusted data / PHP object injection).

## Affected & Fixed Versions
| Plugin | Slug | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Quiz And Survey Master | `quiz-master-next` | `< 11.3.3` (`<= 11.3.2`) | `11.3.3+` |

## Usage
```bash
python3 plugins/wordpress/wp_quiz_master_next/wp_quiz_master_next_cve_2026_141056_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_quiz_master_next/wp_quiz_master_next_cve_2026_141056_audit.py --target wp.example.local --version 11.3.2
```
