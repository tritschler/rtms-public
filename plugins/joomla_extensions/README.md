# Joomla! Extensions (VikAppointments / JoomGrabber / Dropfiles) — Multi-CVE Compliance Audit

## Overview
Passive, strictly read-only version compliance audit plugin for three widely used **Joomla!** extensions covering 4 critical December 2026 advisories:

* **CVE-2026-141957** (`CVSS v4.0: 9.5 Critical`): Unrestricted file upload in custom fields in **VikAppointments** (`1.0.0`–`1.7.11`).
* **CVE-2026-141960** (`CVSS v4.0: 9.3 Critical`): Improper SQL query input validation in rating filters in **VikAppointments** (`1.0.0`–`1.7.9`).
* **CVE-2026-136772** (`CVSS v4.0: 9.5 Critical`): Unrestricted file upload / saving in **JoomGrabber** (`1.0.0`–`6.1.7`).
* **CVE-2026-141215** (`CVSS v4.0: 9.0 Critical`): Missing file extension validation in chunked upload handler in **Dropfiles** (`1.0.0`–`6.5.15`).

## Affected & Patched Versions
| Extension | CVE(s) | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| VikAppointments (`com_vikappointments`) | `CVE-2026-141957`, `CVE-2026-141960` | `1.0.0` – `1.7.11` (`1.0.0` – `1.7.9` for SQLi) | `1.7.12+` |
| JoomGrabber (`com_joomgrabber`) | `CVE-2026-136772` | `1.0.0` – `6.1.7` | `6.1.8+` |
| Dropfiles (`com_dropfiles`) | `CVE-2026-141215` | `1.0.0` – `6.5.15` | `6.5.16+` |

## Usage
```bash
python3 plugins/joomla_extensions/joomla_extensions_cve_2026_141957_audit.py --target https://cms.example.local
python3 plugins/joomla_extensions/joomla_extensions_cve_2026_141957_audit.py --target https://cms.example.local --version vikappointments:1.7.9
python3 plugins/joomla_extensions/joomla_extensions_cve_2026_141957_audit.py --target https://cms.example.local --extension joomgrabber --version 6.1.7
python3 plugins/joomla_extensions/joomla_extensions_cve_2026_141957_audit.py --target https://cms.example.local --dropfiles-version 6.5.15
```
