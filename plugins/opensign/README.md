# OpenSign Authentication Bypass Audit (`CVE-2026-160414`)

Passive, strictly read-only version compliance audit plugin for **OpenSign** self-hosted electronic signature servers.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160414** | **9.3 (Critical)** | OpenSign `<= 3.3.3` | `> 3.3.3` (`3.3.4+`) | Authentication bypass flaw in credential validation allowing unauthenticated contact impersonation and account takeover via `/app/login` and `loginuser`. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied OpenSign version string (`--version`, e.g., `3.3.3`).
2. Scans local OpenSign deployment manifests (`--project-dir`: `VERSION`, `package.json`, `package-lock.json`, `docker-compose.yml`, `.env`, `Chart.yaml`, `values.yaml`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/app/version`, `/version`, `/manifest.json`, `/app/login`, and `/` (default ports `443`, `3000`, `8080`, `80`, `8443`).

## Usage

```bash
python3 plugins/opensign/opensign_cve_2026_160414_audit.py --target https://sign.example.local
python3 plugins/opensign/opensign_cve_2026_160414_audit.py --target sign.example.local --version 3.3.3
python3 plugins/opensign/opensign_cve_2026_160414_audit.py --target /opt/opensign --project-dir /opt/opensign
```

## Remediation

1. Upgrade **OpenSign** to a patched version beyond **`3.3.3`** (`3.3.4+`).
2. Review access logs for `/app/login` and `loginuser`, and rotate potentially exposed contact sessions or credentials.
