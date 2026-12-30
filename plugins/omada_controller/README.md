# TP-Link Omada Controller Cluster Reflection RCE Audit (`CVE-2026-126502`)

Passive, strictly read-only version compliance audit plugin for **TP-Link Omada Controller** (Software Controller for Linux/Windows and Hardware Controllers OC220, OC300, OC400).

## Covered Vulnerability

| CVE | CVSS v4.0 | Product / Platform | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **CVE-2026-126502** | **9.3 (Critical)** | Omada Software Controller (Windows) | `< 6.3.0.111` | `6.3.0.111+` | Unsafe reflection in internal cluster-coordination service allowing arbitrary code execution. |
| **CVE-2026-126502** | **9.3 (Critical)** | Omada Software Controller (Linux) | `< 6.4.0.53` | `6.4.0.53+` | Unsafe reflection in internal cluster-coordination service allowing arbitrary code execution. |
| **CVE-2026-126502** | **9.3 (Critical)** | Omada OC220 V1 / V2 | `< 1.8.12` / `< 2.7.12` | `1.8.12+` / `2.7.12+` | Hardware controller firmware affected by cluster-coordination unsafe reflection flaw. |
| **CVE-2026-126502** | **9.3 (Critical)** | Omada OC300 / OC400 | `< 1.37.12` / `< 1.15.12` | `1.37.12+` / `1.15.12+` | Hardware controller firmware affected by cluster-coordination unsafe reflection flaw. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Omada Controller version string (`--version`, e.g., `6.4.0.52` or `OC300 1.37.11`) with optional `--platform` (`linux`, `windows`, `oc220v1`, `oc220v2`, `oc300`, `oc400`).
2. Scans local deployment files and manifests (`--project-dir`: `VERSION`, `omada.properties`, `manage.conf`, `docker-compose.yml`, `Chart.yaml`, `sbom.json`, `.env`, `inventory.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/info`, `/api/v2/loginStatus`, `/login`, and `/` (default ports `8043`, `8088`, `443`, `8443`, `80`).

## Usage

```bash
python3 plugins/omada_controller/omada_controller_cve_2026_126502_audit.py --target https://omada.example.local:8043
python3 plugins/omada_controller/omada_controller_cve_2026_126502_audit.py --target omada.example.local --version 6.4.0.52 --platform linux
python3 plugins/omada_controller/omada_controller_cve_2026_126502_audit.py --target oc300.example.local --version 1.37.11 --platform oc300
python3 plugins/omada_controller/omada_controller_cve_2026_126502_audit.py --target /opt/omada --project-dir /opt/omada
```

## Remediation

1. Upgrade **Omada Software Controller** to **`6.4.0.53+`** (Linux) or **`6.3.0.111+`** (Windows).
2. Upgrade **Omada Hardware Controllers** to **`1.8.12`** (OC220 V1), **`2.7.12`** (OC220 V2), **`1.37.12`** (OC300), or **`1.15.12`** (OC400) Build `20261212` or later.
3. Restrict access to internal cluster-coordination ports and management interfaces using firewall rules.
