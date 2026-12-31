# LibreChat OAuth/OpenID Email Verification Auth Bypass Audit (`CVE-2026-162891`)

Passive, strictly read-only version compliance audit plugin for **LibreChat** deployments (`CVE-2026-162891`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-162891` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** LibreChat `< 0.9.0`
- **Patched Version:** `0.9.0+`
- **Flaw Category:** Authentication bypass allowing attackers to sign in as existing users by supplying unverified provider emails during Discord or OpenID login.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied LibreChat version (`--version`, e.g. `0.8.9` or `ghcr.io/danny-avila/librechat:v0.8.9`).
2. Scans local deployment/manifest files (`--project-dir`: `VERSION`, `package.json`, `librechat.yaml`, `docker-compose.yml`, `Dockerfile`, `Chart.yaml`, `values.yaml`, `.env`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/config`, `/api/health`, `/`, and `/health` (default ports `3080`, `443`, `80`, `8080`, `8443`) and reports Discord/OpenID configuration indicators.

## Usage

```bash
python3 plugins/librechat/librechat_cve_2026_162891_audit.py --target https://chat.example.com
python3 plugins/librechat/librechat_cve_2026_162891_audit.py --target chat.example.com --version 0.8.9
python3 plugins/librechat/librechat_cve_2026_162891_audit.py --target /opt/librechat --project-dir /opt/librechat
```

## Remediation

Upgrade **LibreChat** immediately to **`0.9.0`** or later.
