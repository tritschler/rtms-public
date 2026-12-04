# WordPress Nik Voice Ticketing AI — CVE-2026-143966 Passive Version Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a WordPress site runs a vulnerable version of **Nik Voice Ticketing AI** (`nik-voice-ticketing-ai`) affected by **CVE-2026-143966** (`CVSS v4.0: 9.3`, Critical).

## Affected & Fixed Versions
| Plugin | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Nik Voice Ticketing AI (`nik-voice-ticketing-ai`) | `CVE-2026-143966` | `< 1.2.5` | `1.2.5+` |

## Usage
```bash
python3 plugins/wordpress/wp_nik_voice_ticketing_ai/wp_nik_voice_ticketing_ai_cve_2026_143966_audit.py --target https://wp.example.com
python3 plugins/wordpress/wp_nik_voice_ticketing_ai/wp_nik_voice_ticketing_ai_cve_2026_143966_audit.py --target https://wp.example.com --version 1.2.4
```
