# Tenable Security Center & Nessus Multi-CVE Critical Compliance Audit (`CVE-2026-131888` / `CVE-2026-131889` / `CVE-2026-131897` / `CVE-2026-103947`)

Passive version compliance audit plugin for **Tenable Security Center** (`< 6.10.0`) and **Tenable Nessus** (`< 10.12.5`).

## Covered Vulnerabilities

| CVE | CVSS v3.1 | Product & Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-131888** | **9.9 (Critical)** | Tenable Security Center `< 6.10.0` | `6.10.0+` | SQL injection in a vulnerability analysis filter running with elevated database privileges. |
| **CVE-2026-131889** | **9.1 (Critical)** | Tenable Security Center `< 6.10.0` | `6.10.0+` | OS command injection in background job handling of uploaded request data. |
| **CVE-2026-131897** | **9.1 (Critical)** | Tenable Security Center `< 6.10.0` | `6.10.0+` | OS command injection in archive file import handling. |
| **CVE-2026-103947** | **9.1 (Critical)** | Tenable Nessus `< 10.12.5` | `10.12.5+` | Insufficient integrity verification of plugin archives obtained through the plugin update channel. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied version string (`--version`, with optional `--product security_center|nessus`).
2. Scans local deployment manifests (`--project-dir`: `Dockerfile`, `docker-compose.yml`, `Chart.yaml`, `values.yaml`) in read-only mode to extract pinned image versions.
3. Sends strictly read-only unauthenticated `GET` requests to standard public metadata endpoints:
   - **Tenable Security Center** (port `443`): `/rest/system` (`response.version`) and web root title/banner.
   - **Tenable Nessus** (port `8834`): `/server/properties` (`server_version`, `nessus_type`) and `Server` header (`NessusWWW`).

## Usage

```bash
python3 plugins/tenable_sc_nessus/tenable_sc_nessus_cve_2026_131888_audit.py --target https://sc.example.local
python3 plugins/tenable_sc_nessus/tenable_sc_nessus_cve_2026_131888_audit.py --target https://nessus.example.local:8834
python3 plugins/tenable_sc_nessus/tenable_sc_nessus_cve_2026_131888_audit.py --target sc.example.local --version 6.9.0
python3 plugins/tenable_sc_nessus/tenable_sc_nessus_cve_2026_131888_audit.py --target nessus.example.local --version 10.12.4 --product nessus
```
