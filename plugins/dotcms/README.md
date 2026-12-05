# dotCMS — 8-CVE Critical Compliance Audit

## Overview
Passive, strictly read-only version compliance plugin verifying whether a **dotCMS** deployment (mainline or `25.07.10 LTS`) is affected by the **8 Critical CVEs** (`CVSS v4.0: 9.0–9.4`) published in December 2026 across the Velocity template sandbox, WebDAV interface, push-publishing receiver, bundled `dotSAML` plugin, content lock-check API, and native password verification.

## Covered CVEs & Affected Versions
| CVE | CVSS | Component | Mainline Patched | `25.07.10 LTS` Patched |
| :--- | :---: | :--- | :--- | :--- |
| `CVE-2026-126099` | 9.4 | Velocity sandbox (`SecureIntrospectorImpl` servlet container access) | `26.11.06-03+` | `25.07.10 LTS v28+` |
| `CVE-2026-115523` | 9.4 | Legacy push-publishing authorization & bundle receiver | `26.10.19-01+` | `25.07.10 LTS v22+` |
| `CVE-2026-64884` | 9.4 | Velocity sandbox (`SecureIntrospectorImpl` restricted-class check) | `26.09.23-01+` | `25.07.10 LTS v21+` |
| `CVE-2026-64883` | 9.4 | WebDAV temporary-file `COPY`/`MOVE` path traversal | `26.10.19-01+` | `25.07.10 LTS v21+` |
| `CVE-2026-126106` | 9.2 | Native password check (`LoginFactory.passwordMatch`) auth bypass | `26.11.09-01+` | `25.07.10 LTS v28+` |
| `CVE-2026-115977` | 9.2 | Bundled `dotSAML` plugin SAML response verification | `26.10.22-01+` | `25.07.10 LTS v24+` |
| `CVE-2026-115991` | 9.2 | Content lock-check endpoints sensitive user record exposure | `26.10.23-02+` | `25.07.10 LTS v23+` |
| `CVE-2026-126111` | 9.0 | Velocity `$xslttool` XSLT transformer secure processing | `26.11.02-01+` | `25.07.10 LTS v28+` |

## Usage
```bash
python3 plugins/dotcms/dotcms_cve_2026_126099_audit.py --target https://cms.example.com
python3 plugins/dotcms/dotcms_cve_2026_126099_audit.py --target https://cms.example.com --version 26.11.03-01
python3 plugins/dotcms/dotcms_cve_2026_126099_audit.py --target https://cms.example.com --version "25.07.10 LTS v24"
```
