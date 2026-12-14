# YurunHttp — Multi-CVE TLS Certificate Validation Compliance Audit (`CVE-2026-151181`, `CVE-2026-151184`)

## Overview
Passive, strictly read-only version compliance plugin for **YurunHttp** (`yurunsoft/yurun-http`) covering **2 critical improper certificate validation vulnerabilities** (`CVSS v4.0: 9.1`).

## Covered CVEs & Affected Versions
| Package | CVE | CVSS v4.0 | Affected Versions | Patched Version | Flaw Category |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `yurunsoft/yurun-http` | `CVE-2026-151181` | `9.1` | `< 5.2.0` | `5.2.0` | Improper certificate validation (`isVerifyCA` defaults to `false`) |
| `yurunsoft/yurun-http` | `CVE-2026-151184` | `9.1` | `< 5.1.1` | `5.1.1` (`5.2.0` for both) | Improper certificate validation (Swoole HTTP/2 handler) |

## Passive Audit Methodology
This plugin performs strictly read-only SemVer version evaluation from a supplied `--version` parameter or by passively inspecting local PHP Composer dependency manifests (`composer.lock`, `vendor/composer/installed.json`, `composer.json`). It never executes PHP/Composer commands, initiates TLS connections, or modifies project files.

## Usage
```bash
python3 plugins/yurunhttp/yurunhttp_cve_2026_151181_audit.py --target /path/to/php-app
python3 plugins/yurunhttp/yurunhttp_cve_2026_151181_audit.py --target app.example.local --version 5.1.0
python3 plugins/yurunhttp/yurunhttp_cve_2026_151181_audit.py --target app.example.local --version 5.1.5
```
