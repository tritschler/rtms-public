# Ubiquiti UniFi OS Security Compliance Audit (`CVE-2026-162355` / `CVE-2026-162356` / `CVE-2026-162357`)

Passive, strictly read-only version compliance audit plugin for **Ubiquiti UniFi OS** consoles, gateways, NVRs, and UniFi OS Server deployments (Ubiquiti Security Advisory Bulletin 075).

## Covered Vulnerabilities

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-162355** | **9.6 (Critical)** | UniFi OS `< 6.1.13`, OS Server `< 6.0.27`, Express 7 `< 5.2.18` | `6.1.13+` / `6.0.27+` / `5.2.18+` | External control of file name or path allowing sensitive information exposure affecting external directory accounts. |
| **CVE-2026-162356** | **9.6 (Critical)** | UniFi OS `< 6.1.13`, OS Server `< 6.0.27`, Express 7 `< 5.2.18` | `6.1.13+` / `6.0.27+` / `5.2.18+` | Missing authorization allowing low-privilege network actors to access sensitive data for unauthorized directory changes. |
| **CVE-2026-162357** | **9.0 (Critical)** | UniFi OS `< 6.1.13`, OS Server `< 6.0.27`, Express 7 `< 5.2.18` | `6.1.13+` / `6.0.27+` / `5.2.18+` | Session isolation weakness allowing authentication bypass to gain unauthorized access to the host device. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied UniFi OS version string (`--version`, e.g., `6.1.12` or `UniFi OS Server 6.0.26`) with optional `--variant` (`appliance`, `server`, `express7`).
2. Scans local deployment/inventory files (`--project-dir`: `VERSION`, `unifi-os.json`, `system.properties`, `docker-compose.yml`, `Chart.yaml`, `sbom.json`, `.env`, `inventory.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/system`, `/proxy/network/api/s/default/stat/sysinfo`, `/status`, `/api/info`, and `/` (default ports `443`, `8443`, `11443`, `80`).

## Usage

```bash
python3 plugins/unifi_os/unifi_os_cve_2026_162355_audit.py --target https://unifi.example.local
python3 plugins/unifi_os/unifi_os_cve_2026_162355_audit.py --target unifi.example.local --version 6.1.12
python3 plugins/unifi_os/unifi_os_cve_2026_162355_audit.py --target unifi-server.example.local --version 6.0.26 --variant server
python3 plugins/unifi_os/unifi_os_cve_2026_162355_audit.py --target /opt/unifi-inventory --project-dir /opt/unifi-inventory
```

## Remediation

1. Upgrade **UniFi OS** appliances (Dream Machine, Cloud Key, Cloud Gateway, UNVR, etc.) to **`6.1.13`** or later.
2. Upgrade **UniFi OS Server** to **`6.0.27`** or later.
3. Upgrade **UniFi Express 7** to **`5.2.18`** or later.
