# OAuth2 Proxy Skip-Auth Path Normalization Audit (`CVE-2026-162896`)

Passive, strictly read-only version compliance audit plugin for **OAuth2 Proxy** deployments (`CVE-2026-162896`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-162896` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** OAuth2 Proxy `7.5.1` to `< 7.15.5`
- **Patched Version:** `7.15.5+`
- **Flaw Category:** Authentication bypass via inconsistent `skip-auth` path interpretation between `isAllowedPath()` and `GetRequestPath()` when `--skip-auth-route` or `--skip-auth-regex` exemptions are configured.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied OAuth2 Proxy version (`--version`, e.g. `7.15.4` or `quay.io/oauth2-proxy/oauth2-proxy:v7.15.4`).
2. Scans local deployment/manifest files (`--project-dir`: `VERSION`, `go.mod`, `oauth2-proxy.cfg`, `Chart.yaml`, `values.yaml`, `docker-compose.yml`, `Dockerfile`, `sbom.json`) in strictly read-only mode and reports `skip-auth` configuration indicators.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/ping`, `/oauth2/userinfo`, `/oauth2/auth`, and `/` (default ports `4180`, `443`, `80`, `8080`, `8443`).

## Usage

```bash
python3 plugins/oauth2_proxy/oauth2_proxy_cve_2026_162896_audit.py --target https://auth.example.com
python3 plugins/oauth2_proxy/oauth2_proxy_cve_2026_162896_audit.py --target auth.example.com --version 7.15.4
python3 plugins/oauth2_proxy/oauth2_proxy_cve_2026_162896_audit.py --target /opt/oauth2-proxy --project-dir /opt/oauth2-proxy
```

## Remediation

Upgrade **OAuth2 Proxy** immediately to **`7.15.5`** or later.
