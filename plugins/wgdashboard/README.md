# WGDashboard Client Reset Token Brute-Force Audit (`CVE-2026-163768`)

Passive, strictly read-only version compliance audit plugin for **WGDashboard** deployments (`CVE-2026-163768`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-163768` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** WGDashboard `4.3.0` to `< 4.3.5`
- **Patched Version:** `4.3.5+`
- **Flaw Category:** Improper restriction of excessive authentication attempts on `/client/api/resetPassword`, allowing six-digit password reset token brute-forcing, client account takeover, and WireGuard private key exposure.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied WGDashboard version (`--version`, e.g. `4.3.4` or `donaldzou/wgdashboard:v4.3.4`).
2. Scans local deployment/configuration files (`--project-dir`: `VERSION`, `wgdashboard.conf`, `src/wgd.py`, `src/dashboard.py`, `docker-compose.yml`, `Dockerfile`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/getDashboardVersion`, `/`, `/signin`, and `/client` (default ports `10086`, `443`, `80`, `8080`, `8443`).

## Usage

```bash
python3 plugins/wgdashboard/wgdashboard_cve_2026_163768_audit.py --target https://wg.example.com
python3 plugins/wgdashboard/wgdashboard_cve_2026_163768_audit.py --target wg.example.com --version 4.3.4
python3 plugins/wgdashboard/wgdashboard_cve_2026_163768_audit.py --target /opt/wgdashboard --project-dir /opt/wgdashboard
```

## Remediation

Upgrade **WGDashboard** immediately to **`4.3.5`** or later and restrict public exposure of management/client interfaces.
