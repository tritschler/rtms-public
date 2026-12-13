# Better Auth — Multi-CVE Authentication Bypass Compliance Audit (`CVE-2026-150674`, `CVE-2026-150675`)

## Overview
Passive, strictly read-only version compliance plugin for **better-auth** (`better-auth` and `@better-auth/electron`) covering **2 critical authentication bypass vulnerabilities** (`CVSS v4.0: 9.1`).

## Covered CVEs & Affected Versions
| Package | CVE | CVSS v4.0 | Affected Versions | Patched Version | Flaw Category |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `better-auth` | `CVE-2026-150674` | `9.1` | `1.3.7` to `< 1.7.16`; `1.8.0-beta.0` to `< 1.8.0-beta.5` | `1.7.16` / `1.8.0-beta.5` | Authentication bypass (`emailOTP` plugin) |
| `@better-auth/electron` | `CVE-2026-150675` | `9.1` | `1.5.0-beta.12` to `< 1.7.16`; `1.8.0-beta.0` to `< 1.8.0-beta.5` | `1.7.16` / `1.8.0-beta.5` | Two-factor authentication bypass (desktop auth codes) |

## Passive Audit Methodology
This plugin performs strictly read-only SemVer 2.0.0 version evaluation (including prerelease tags) from supplied `--version` / `--electron-version` parameters or by passively inspecting local Node.js dependency manifests (`package-lock.json`, `package.json`, `yarn.lock`, `pnpm-lock.yaml`). It never executes Node/npm commands or sends authentication traffic.

## Usage
```bash
python3 plugins/better_auth/better_auth_cve_2026_150674_audit.py --target /path/to/node-app
python3 plugins/better_auth/better_auth_cve_2026_150674_audit.py --target app.example.local --version 1.7.15
python3 plugins/better_auth/better_auth_cve_2026_150674_audit.py --target app.example.local --electron-version 1.8.0-beta.4
```
