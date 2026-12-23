# Grafana SQL Expressions Memory Corruption RCE Audit (`CVE-2026-142621`)

Passive, strictly read-only version compliance audit plugin for **Grafana** observability servers.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-142621** | **9.2 (Critical)** | Grafana `12.0.0` – `12.4.17`, `13.0.x < 13.0.16`, `13.1.x < 13.1.13`, `13.2.x < 13.2.9`, `13.3.x < 13.3.4`, `13.4.0` | `12.4.18`, `13.0.16`, `13.1.13`, `13.2.9`, `13.3.4`, `13.4.1` | Race condition in Grafana SQL expressions (`sqlExpressions`, enabled by default from `13.1.0`) can corrupt memory and lead to server crash or arbitrary code execution. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Grafana version string (`--version`, e.g., `13.1.10`).
2. Scans local Grafana installation or configuration files (`--project-dir`: `VERSION`, `package.json`, `grafana.ini`, `conf/defaults.ini`, `conf/custom.ini`, `docker-compose.yml`, `inventory.json`, `inventory.yml`) in read-only mode, recording `sqlExpressions` and `[auth.anonymous]` indicators if present.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/health`, `/api/frontend/settings`, `/login`, and `/` (default port `3000`) to extract `version` from JSON or `grafanaBootData`.

## Usage

```bash
python3 plugins/grafana/grafana_cve_2026_142621_audit.py --target https://grafana.example.local:3000
python3 plugins/grafana/grafana_cve_2026_142621_audit.py --target grafana.example.local --version 13.1.10
python3 plugins/grafana/grafana_cve_2026_142621_audit.py --target /etc/grafana --project-dir /etc/grafana
```

## Remediation

1. Upgrade **Grafana** immediately to **`12.4.18`**, **`13.0.16`**, **`13.1.13`**, **`13.2.9`**, **`13.3.4`**, or **`13.4.1`** (or later).
2. As an interim mitigation, disable the `sqlExpressions` feature toggle in `grafana.ini` and disable unauthenticated Viewer access.
