# Rapid7 Velociraptor Debug Log Ring XSS Compliance Audit (`CVE-2026-156984`)

Passive, strictly read-only version compliance audit plugin for **Rapid7 Velociraptor** DFIR and endpoint visibility servers.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-156984** | **9.6 (Critical)** | `Velociraptor` `< 0.77.6` | `0.77.6+` | Unauthenticated HTML injection into the server's in-memory log ring triggers Stored XSS when `SERVER_ADMIN` users inspect `/debug/`. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Rapid7 Velociraptor SemVer version string (`--version`, e.g., `0.77.5` or `v0.77.6`).
2. Scans local deployment and configuration manifests (`--project-dir`: `VERSION`, `server.config.yaml`, `go.mod`, `Chart.yaml`, `values.yaml`, `docker-compose.yml`, `sbom.json`, `.env`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/app/index.html`, `/api/v1/GetServerMetadata`, `/metrics`, `/version`, and `/` (default ports `8889`, `8000`, `8001`, `443`, `8443`, `80`, `8080`).

## Usage

```bash
python3 plugins/velociraptor/velociraptor_cve_2026_156984_audit.py --target velociraptor.example.local
python3 plugins/velociraptor/velociraptor_cve_2026_156984_audit.py --target velociraptor.example.local --version 0.77.5
python3 plugins/velociraptor/velociraptor_cve_2026_156984_audit.py --target /opt/velociraptor --project-dir /opt/velociraptor
```

## Remediation

1. Upgrade **Rapid7 Velociraptor** to **`0.77.6`** or later across all server deployments.
2. Restrict administrative GUI and `/debug/` access, and prefer offline profile archive downloads (`everything.zip`) if immediate upgrade is not possible.
