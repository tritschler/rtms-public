# Zimbra Collaboration Suite (ZCS) — 6-CVE Critical Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a **Zimbra Collaboration Suite (ZCS)** deployment is affected by the **6 Critical CVEs** (`CVSS v3.1: 9.3–9.8`) published in December 2026 affecting the OnlyOffice integration, Classic Web Client, Attach Mail Zimlet, and XML sanitizer.

## Covered CVEs & Affected Versions
| CVE | CVSS | Component | Affected Versions | Patched Baseline |
| :--- | :---: | :--- | :--- | :--- |
| `CVE-2026-93646` | 9.8 | OnlyOffice Integration (JWT authorization) | `10.1.16` through `10.1.20` | `10.1.22+` *(public route blocked in `10.1.21`)* |
| `CVE-2026-93648` | 9.3 | Classic Web Client (iCalendar organizer) | `10.1.0` through `10.1.21` | `10.1.22+` |
| `CVE-2026-137834` | 9.3 | Classic Web Client (iCalendar RESOURCE attendee) | `10.1.0` through `10.1.21` | `10.1.22+` |
| `CVE-2026-137835` | 9.3 | Attach Mail Zimlet | `10.1.0` through `10.1.21` | `10.1.22+` |
| `CVE-2026-137836` | 9.3 | XML Sanitizer (text nodes) | `10.1.0` through `10.1.21` | `10.1.22+` |
| `CVE-2026-137837` | 9.3 | XML Sanitizer (`xml-stylesheet`) | `10.1.0` through `10.1.21` | `10.1.22+` |

## Usage
```bash
python3 plugins/zimbra/zimbra_cve_2026_93646_audit.py --target https://mail.example.com
python3 plugins/zimbra/zimbra_cve_2026_93646_audit.py --target https://mail.example.com --version 10.1.20_GA_4712
```
