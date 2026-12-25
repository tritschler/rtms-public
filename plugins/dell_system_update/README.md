# Dell System Update Stack-Based Buffer Overflow Compliance Audit (`CVE-2026-128955`)

Passive, strictly read-only version compliance audit plugin for **Dell System Update (DSU)** on enterprise servers.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-128955** | **9.8 (Critical)** | Dell System Update `< 2.3.0.2` | `2.3.0.2` | Stack-based buffer overflow vulnerability in Dell System Update prior to `2.3.0.2` allowing unauthenticated remote code execution. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Dell System Update version string (`--version`, e.g., `2.3.0.1`).
2. Scans local Dell System Update installation or package inventory files (`--project-dir`: `VERSION`, `dsu.cfg`, `dsu.conf`, `invcol.xml`, `inventory.xml`, `inventory.json`, `inventory.yml`, `rpm_qa.txt`, `dpkg_l.txt`, `package_info.txt`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/api/version`, `/dsu/version`, and `/redfish/v1/` (default ports `443`, `8443`, `1311`, `80`, `8080`) when management endpoints expose DSU metadata.

## Usage

```bash
python3 plugins/dell_system_update/dell_system_update_cve_2026_128955_audit.py --target srv-dell-01 --version 2.3.0.1
python3 plugins/dell_system_update/dell_system_update_cve_2026_128955_audit.py --target /opt/dell/toolkit --project-dir /opt/dell/toolkit
python3 plugins/dell_system_update/dell_system_update_cve_2026_128955_audit.py --target https://srv-dell-01.example.local
```

## Remediation

1. Upgrade **Dell System Update** immediately to **`2.3.0.2`** or later on all managed Dell servers.
2. Restrict remote management and repository update endpoints to trusted administrative networks.
