# Linksys Velop LN1100 Firmware Multi-CVE Compliance Audit (`CVE-2026-156256` et al.)

Passive, strictly read-only firmware compliance audit plugin for **Linksys Velop LN1100** mesh routers.

## Covered Vulnerabilities (7 Critical CVEs)

| CVE | CVSS v4.0 | Affected Firmware | Component / Defect Category |
| :--- | :---: | :--- | :--- |
| **CVE-2026-156256** | **10.0 (Critical)** | `1.0.9.216616`, `1.0.1.213146`, `1.0.8.216033` | OS command injection in BLE `btsetup` provisioning GATT service |
| **CVE-2026-156255** | **9.4 (Critical)** | `1.0.9.216616` | Path traversal in Web Interface CGI handler (`/cgi-bin/container.cgi`) |
| **CVE-2026-156254** | **9.4 (Critical)** | `1.0.9.216616` | OS command injection in JNAP Diagnostics (`ExecSysCommand`) |
| **CVE-2026-156241** | **9.4 (Critical)** | `1.0.9.216616` | OS command injection in JNAP Action Handler (`BTRequestGetSmartConnectStatus`) |
| **CVE-2026-156240** | **9.4 (Critical)** | `1.0.9.216616` | OS command injection in JNAP Action Handler (`BTRequestStartSmartConnectClient`) |
| **CVE-2026-156239** | **9.4 (Critical)** | `1.0.9.216616` | OS command injection in JNAP Action Handler (`BTRequestGetSmartConnectStatus`) |
| **CVE-2026-156238** | **9.4 (Critical)** | `1.0.9.216616` | OS command injection in SmartConnect (`Ol_SetSmartConnectServer`) |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied firmware version string (`--version`, e.g., `1.0.9.216616`).
2. Scans local device inventory/export files (`--project-dir`: `device_info.json`, `sysinfo.txt`, `sysinfo.cgi`, `firmware.txt`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/sysinfo.cgi`, `/ui/dynamic/login.html`, and `/JNAP/` without sending JNAP action mutations or BLE requests.

## Usage

```bash
python3 plugins/linksys_velop_ln1100/linksys_velop_ln1100_cve_2026_156256_audit.py --target https://192.168.1.1
python3 plugins/linksys_velop_ln1100/linksys_velop_ln1100_cve_2026_156256_audit.py --target 192.168.1.1 --version 1.0.9.216616
python3 plugins/linksys_velop_ln1100/linksys_velop_ln1100_cve_2026_156256_audit.py --target ./device-export --project-dir ./device-export
```

## Remediation

1. Apply patched Linksys Velop LN1100 firmware (`> 1.0.9.216616`) as soon as released.
2. Disable remote WAN management and isolate router administration / JNAP endpoints to trusted LANs.
3. Replace end-of-support or unpatched hardware where vendor patches are unavailable.
