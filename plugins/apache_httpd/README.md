# Apache HTTP Server (`mod_http2`) — CVE-2026-137827 Passive Compliance Audit

## Overview
Passive, strictly read-only version and HTTP/2 (`ALPN h2`) compliance audit for **Apache HTTP Server (`httpd`)** covering **CVE-2026-137827** (`CVSS v3.1: 9.8 Critical`), a race condition (`CWE-362`) during host name lookups in `mod_http2` that can cause heap memory corruption, process crashes, and potential remote code execution when HTTP/2 is enabled alongside reverse DNS lookups (`HostnameLookups On/Double` or `Require host`).

## Affected & Patched Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :---: | :--- | :---: |
| Apache HTTP Server (`httpd` / `mod_http2`) | `CVE-2026-137827` | `2.4.17` – `2.4.71` (`< 2.4.72`) | `2.4.72+` *(or vendor errata, e.g. Red Hat `RHSA-2026:113684`)* |

## Usage
```bash
python3 plugins/apache_httpd/apache_httpd_cve_2026_137827_audit.py --target https://web.example.local
python3 plugins/apache_httpd/apache_httpd_cve_2026_137827_audit.py --target https://web.example.local --version 2.4.71
python3 plugins/apache_httpd/apache_httpd_cve_2026_137827_audit.py --target https://web.example.local --version 2.4.62 --config-dir /etc/httpd/conf
```
