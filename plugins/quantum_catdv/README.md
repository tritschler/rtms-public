# Quantum CatDV Server Account Creation Restriction Audit (`CVE-2026-156441`)

Passive, strictly read-only version compliance audit plugin for **Quantum CatDV Server** (formerly Square Box CatDV) media asset management servers.

## Covered Vulnerability (Fixed in CatDV Server `10.8.1`)

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-156441** | **9.1 (Critical)** | Quantum CatDV Server `< 10.8.1` | `10.8.1` | Improper restriction of user account creation allowing unauthorized remote account creation (reported as actively exploited in December 2026). |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied CatDV Server version string (`--version`, e.g., `10.8.0`).
2. Scans local application/inventory manifests (`--project-dir`: `version.json`, `inventory.json`, `catdv.properties`, `server.properties`, `sbom.json`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/catdv/`, `/catdv/api/1/info`, `/api/1/info`, and `/catdv/login` without creating accounts or authenticating.

## Usage

```bash
python3 plugins/quantum_catdv/quantum_catdv_cve_2026_156441_audit.py --target https://catdv.example.local
python3 plugins/quantum_catdv/quantum_catdv_cve_2026_156441_audit.py --target catdv.example.local --version 10.8.0
python3 plugins/quantum_catdv/quantum_catdv_cve_2026_156441_audit.py --target ./catdv-server --project-dir ./catdv-server
```

## Remediation

1. Upgrade **Quantum CatDV Server** to **`10.8.1`** or later immediately.
2. Audit administrator and user account lists for unexpected accounts.
3. Restrict network access to the CatDV web interface and API behind VPN or trusted allowlists.
