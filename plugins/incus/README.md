# Incus — 20-CVE Critical Compliance Audit (`CVE-2026-150314` through `CVE-2026-150684`)

## Overview
Passive, strictly read-only version compliance plugin for **Incus** (`incusd`) covering **20 critical vulnerabilities** (`CVSS v4.0: 9.0–9.4`) affecting privilege isolation, project authorization boundaries, TLS/OIDC authentication, cluster request forwarding, and storage/backup handling prior to Incus `7.7.0` (and `6.0.0`–`< 6.0.8` on the 6.0 LTS branch).

## Vulnerability Context
Incus is a widely deployed Linux system container and virtual machine manager (the community successor to Canonical LXD) used to operate multi-tenant workloads and private cloud infrastructure. Because `incusd` enforces host-level isolation boundaries, storage mounts, and API authentication, unpatched deployments expose hosts to privilege escalation, authorization bypass, configuration injection, and credential disclosure across 20 coordinated CVEs. Performing a single passive version check against the `/1.0` metadata API enables rapid fleet-wide patch compliance verification.

## Covered CVEs & Affected Versions
| CVE | CVSS v4.0 | Affected Versions | Patched Version | Flaw Category |
| :--- | :---: | :--- | :---: | :--- |
| `CVE-2026-150314` | `9.4` | `< 7.7.0` | `7.7.0` | Privilege escalation (environment handling) |
| `CVE-2026-150315` | `9.4` | `6.0.0` – `< 6.0.8` | `6.0.8` | Configuration injection (instance config) |
| `CVE-2026-150319` | `9.4` | `< 7.7.0` | `7.7.0` | Privilege escalation (filesystem stream import) |
| `CVE-2026-150320` | `9.4` | `< 7.7.0` | `7.7.0` | Privilege escalation (host device node access) |
| `CVE-2026-150331` | `9.0` | `< 7.7.0` | `7.7.0` | Information disclosure (API / artifacts) |
| `CVE-2026-150333` | `9.0` | `< 7.7.0` | `7.7.0` | Authorization bypass (instances/snapshots/images) |
| `CVE-2026-150334` | `9.0` | `< 7.7.0` | `7.7.0` | Authorization bypass (storage/backup/bucket API) |
| `CVE-2026-150336` | `9.4` | `< 7.7.0` | `7.7.0` | Unsafe library loading (file API / SFTP helper) |
| `CVE-2026-150337` | `9.3` | `< 7.7.0` | `7.7.0` | Improper trust of user-controlled resources |
| `CVE-2026-150338` | `9.4` | `< 7.7.0` | `7.7.0` | Configuration injection (project restriction bypass) |
| `CVE-2026-150339` | `9.4` | `< 7.7.0` | `7.7.0` | Host isolation escape / path traversal |
| `CVE-2026-150340` | `9.4` | `< 7.7.0` | `7.7.0` | Path traversal and symlink following |
| `CVE-2026-150341` | `9.2` | `< 7.7.0` | `7.7.0` | OIDC JWT authentication bypass |
| `CVE-2026-150342` | `9.4` | `< 7.7.0` | `7.7.0` | TLS client certificate trust validation flaws |
| `CVE-2026-150346` | `9.4` | `< 7.7.0` | `7.7.0` | Missing `block.create_options` restriction |
| `CVE-2026-150350` | `9.4` | `< 7.7.0` | `7.7.0` | Authorization bypass (backup volume import) |
| `CVE-2026-150681` | `9.0` | `< 7.7.0` | `7.7.0` | Project restriction bypass (`AllowProfileUpdate` / `allowInstanceUpdate`) |
| `CVE-2026-150682` | `9.0` | `7.3.0` – `< 7.7.0` | `7.7.0` | Authorization bypass (`Router.isRestrictedTLS`) |
| `CVE-2026-150683` | `9.4` | `< 7.7.0` | `7.7.0` | Authentication bypass (forwarded cluster request headers) |
| `CVE-2026-150684` | `9.4` | `< 7.7.0` | `7.7.0` | Privilege escalation (restricted CA-issued clients) |

## Passive Audit Methodology
This plugin performs a strictly read-only HTTPS `GET /1.0` request to inspect the `metadata.environment.server` and `metadata.environment.server_version` fields (or evaluates an inventory-supplied `--version` string). It confirms the target identifies as `incus` and never authenticates, creates instances, or alters daemon state.

## Usage
```bash
python3 plugins/incus/incus_cve_2026_150314_audit.py --target https://incus.example.local:8443
python3 plugins/incus/incus_cve_2026_150314_audit.py --target https://incus.example.local:8443 --version 7.6.0
python3 plugins/incus/incus_cve_2026_150314_audit.py --target https://incus.example.local:8443 --version 6.0.7
```
