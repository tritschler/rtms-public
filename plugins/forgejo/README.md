# Forgejo Pull Request Base-Ref Workflow Execution Audit (`CVE-2026-159194`)

Passive, strictly read-only version compliance audit plugin for **Forgejo** self-hosted Git forges.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-159194** | **9.9 (Critical)** | Forgejo `< 15.0.15`, `16.x`, `17.x < 17.0.5` | `15.0.15`, `17.0.5` | A pull request created with an unintended Git reference as a base branch can trigger attacker-supplied workflows under `pull_request_target` with access to repository secrets (actively exploited in December 2026). |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Forgejo version string (`--version`, e.g., `15.0.14`).
2. Scans local Forgejo installation or configuration files (`--project-dir`: `VERSION`, `app.ini`, `conf/app.ini`, `custom/conf/app.ini`, `docker-compose.yml`, `package.json`, `go.mod`, `inventory.json`, `inventory.yml`) in read-only mode, recording Forgejo Actions enablement indicators if present.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/user/login`, `/`, and `/api/v1/version` (default ports `3000`, `443`, `80`, `8443`) to extract the Forgejo `version` metadata.

## Usage

```bash
python3 plugins/forgejo/forgejo_cve_2026_159194_audit.py --target https://forgejo.example.local
python3 plugins/forgejo/forgejo_cve_2026_159194_audit.py --target forgejo.example.local --version 15.0.14
python3 plugins/forgejo/forgejo_cve_2026_159194_audit.py --target /etc/forgejo --project-dir /etc/forgejo
```

## Remediation

1. Upgrade **Forgejo** immediately to **`15.0.15`**, **`17.0.5`**, or later.
2. Audit recent pull requests and `pull_request_target` workflow execution logs for anomalies, and rotate any repository secrets that may have been exposed.
