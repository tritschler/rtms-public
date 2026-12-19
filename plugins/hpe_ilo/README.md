# HPE Integrated Lights-Out (iLO 5 / iLO 6 / iLO 7) IPMI-over-LAN Audit (`CVE-2026-155706`)

Passive firmware compliance audit plugin for **HPE Integrated Lights-Out (iLO 5, iLO 6, and iLO 7)** baseboard management controllers (BMCs).

## Covered Vulnerability

| CVE | CVSS v4.0 | Product / Generation | Affected Firmware | Fixed Firmware | Summary |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **CVE-2026-155706** | **9.2 (Critical)** | **HPE iLO 5** | `1.35` – `3.22` | `3.23+` | Unauthenticated exposure of authentication-related information via IPMI-over-LAN under certain conditions. |
| **CVE-2026-155706** | **9.2 (Critical)** | **HPE iLO 6** | `1.10` – `1.79` | `1.80+` | Same flaw on HPE iLO 6 management processors. |
| **CVE-2026-155706** | **9.2 (Critical)** | **HPE iLO 7** | `1.19.00` – `1.25.02` | `1.27+` | Same flaw on HPE iLO 7 management processors. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied firmware version (`--version`, optionally with `--generation 5|6|7`).
2. Scans local Redfish/XML/inventory exports (`--project-dir`: `redfish.json`, `ilo_inventory.json`, `xmldata.xml`, `inventory.yml`) in read-only mode.
3. Sends a non-intrusive unauthenticated HTTP/HTTPS `GET` request to `/redfish/v1/` and `/xmldata?item=All` to extract passive iLO generation and firmware metadata.

## Usage

```bash
python3 plugins/hpe_ilo/hpe_ilo_cve_2026_155706_audit.py --target https://ilo-host.example.local
python3 plugins/hpe_ilo/hpe_ilo_cve_2026_155706_audit.py --target ilo-host.example.local --generation 6 --version 1.79
python3 plugins/hpe_ilo/hpe_ilo_cve_2026_155706_audit.py --target ./exports/bmc --project-dir ./exports/bmc
```
