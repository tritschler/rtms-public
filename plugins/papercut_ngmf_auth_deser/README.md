# PaperCut NG/MF Username Normalization & Deserialization Audit (`CVE-2026-160620` / `CVE-2026-160619`)

Passive, strictly read-only version compliance audit plugin for **PaperCut NG/MF** print management servers.

## Covered Vulnerabilities

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160620** | **9.2 (Critical)** | `< 25.0.15`, `26.0.0`–`< 26.0.8` | `25.0.15+` / `26.0.8+` | Access rights derived from a normalized username rather than the authenticated account, allowing privilege escalation. |
| **CVE-2026-160619** | **9.2 (Critical)** | `< 25.0.15`, `26.0.0`–`< 26.0.8` | `25.0.15+` / `26.0.8+` | Untrusted data deserialization in a PaperCut MF device integration leading to arbitrary code execution. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied PaperCut NG/MF version string (`--version`, e.g., `25.0.14` or `26.0.7`).
2. Scans local deployment files and manifests (`--project-dir`: `VERSION`, `server.properties`, `application.properties`, `docker-compose.yml`, `Chart.yaml`, `sbom.json`, `.env`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/app`, `/user`, `/admin`, `/api/health`, `/version`, and `/` (default ports `9192`, `9191`, `443`, `8443`, `80`).

## Usage

```bash
python3 plugins/papercut_ngmf_auth_deser/papercut_ngmf_auth_deser_cve_2026_160620_audit.py --target https://print.example.local:9192
python3 plugins/papercut_ngmf_auth_deser/papercut_ngmf_auth_deser_cve_2026_160620_audit.py --target print.example.local --version 26.0.7
python3 plugins/papercut_ngmf_auth_deser/papercut_ngmf_auth_deser_cve_2026_160620_audit.py --target /opt/papercut --project-dir /opt/papercut
```

## Remediation

1. Upgrade **PaperCut NG/MF** to **`25.0.15`** (for `25.x` deployments) or **`26.0.8`** (for `26.x` deployments) or later.
2. Migrate EOL `24.x` and earlier instances to a supported patched release (`25.0.15+` or `26.0.8+`).
