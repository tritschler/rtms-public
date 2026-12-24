# Open WebUI Terminal Preview Proxy Path Normalization Audit (`CVE-2026-154786`)

Passive, strictly read-only version compliance audit plugin for **Open WebUI** self-hosted AI platforms.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-154786** | **9.6 (Critical)** | Open WebUI `0.13.0` – `0.13.4` (`< 0.13.5`) | `0.13.5` | The Browser tab's terminal preview proxy normalizes the page path only after prepending the preview-session prefix, allowing preview path escape to non-administrative terminal API operations when Tool Servers are enabled. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Open WebUI version string (`--version`, e.g., `0.13.4`).
2. Scans local Open WebUI installation or deployment files (`--project-dir`: `VERSION`, `package.json`, `pyproject.toml`, `docker-compose.yml`, `.env`, `inventory.json`, `inventory.yml`) in read-only mode, recording Tool Server configuration indicators if present.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/config`, `/api/version`, and `/` (default ports `8080`, `3000`, `443`, `80`, `8443`) to extract Open WebUI `version` metadata.

## Usage

```bash
python3 plugins/open_webui/open_webui_cve_2026_154786_audit.py --target http://openwebui.example.local:8080
python3 plugins/open_webui/open_webui_cve_2026_154786_audit.py --target openwebui.example.local --version 0.13.4
python3 plugins/open_webui/open_webui_cve_2026_154786_audit.py --target /opt/open-webui --project-dir /opt/open-webui
```

## Remediation

1. Upgrade **Open WebUI** immediately to **`0.13.5`** or later.
2. Audit configured terminal server connections and rotate any terminal connection credentials that may have been exposed.
