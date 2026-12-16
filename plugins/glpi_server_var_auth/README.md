# GLPI — Server-Variable Authentication Bypass Compliance Audit (`CVE-2026-133468`)

## Overview
Passive, strictly read-only version compliance plugin for **GLPI** covering **CVE-2026-133468** (`CVSS v4.0: 9.2 Critical`), an improper authentication vulnerability affecting deployments configured to authenticate users directly via web server environment variables.

## Vulnerability Context
GLPI is a widely deployed open-source IT asset management (CMDB) and service desk (ITSM) platform. When an instance is configured to authenticate users through web server variables backed by an unsecured HTTP request variable, versions from `0.71` through `< 11.0.12` and `12.0.0` are susceptible to authentication bypass. Passive version auditing enables rapid identification of instances requiring an upgrade to `11.0.12` or `12.0.1`.

## Affected & Patched Versions
| Product / Branch | CVE | CVSS v4.0 | Affected Versions | Patched Version |
| :--- | :---: | :---: | :--- | :---: |
| GLPI `0.71` – `11.0.x` | `CVE-2026-133468` | `9.2` | `>= 0.71`, `< 11.0.12` | `11.0.12` |
| GLPI `12.0.x` | `CVE-2026-133468` | `9.2` | `12.0.0` | `12.0.1` |

## Passive Audit Methodology
This plugin performs strictly read-only HTTP/HTTPS `GET` checks against standard GLPI web paths (`/`, `/front/login.php`, `/index.php`, `/apirest.php`) to read disclosed version strings or evaluates an inventory-supplied `--version` value. It never sends crafted authentication headers, attempts login, or alters application state.

## Usage
```bash
python3 plugins/glpi_server_var_auth/glpi_server_var_auth_cve_2026_133468_audit.py --target https://glpi.example.local
python3 plugins/glpi_server_var_auth/glpi_server_var_auth_cve_2026_133468_audit.py --target https://glpi.example.local --version 11.0.11
```

## Remediation
1. Upgrade GLPI to **`11.0.12`** (11.x branch) or **`12.0.1`** (12.x branch) or later.
2. Review **Setup > Authentication > Others authentication methods** and ensure the login storage field does not rely on unsecured client-controlled HTTP request variables.
