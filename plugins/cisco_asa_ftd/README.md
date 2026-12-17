# Cisco Secure Firewall ASA & FTD VPN Web Server Compliance Audit (`CVE-2026-131524`)

Passive version compliance audit plugin for **Cisco Secure Firewall Adaptive Security Appliance (ASA) Software** and **Cisco Secure Firewall Threat Defense (FTD) Software**.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Software | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-131524** | **10.0 (Critical)** | Cisco ASA `9.16.x`, `9.18.x`, `9.19.x`, `9.20.x`, `9.22.x`, `9.23.x`, `9.24.x` & Cisco FTD `7.0.x`, `7.2.x`, `7.3.x`, `7.4.x`, `7.6.x`, `7.7.x`, `10.0.0` | Unauthenticated remote code execution / DoS in the VPN web server due to improper buffer handling. |

* **Vendor Advisory:** `https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV`

## Affected Version Ranges (per NVD CPE records)

* **Cisco ASA Software:**
  * `9.16.1` – `9.16.4.92`
  * `9.18.1` – `9.18.4.135`
  * `9.19.1` – `9.19.1.42`
  * `9.20.1` – `9.20.4.235`
  * `9.22.1.1` – `9.22.3.5`
  * `9.23.1` – `9.23.1.195`
  * `9.24.1` – `9.24.1.155`
* **Cisco FTD Software:**
  * `7.0.0` – `7.0.9`
  * `7.2.0` – `7.2.11`
  * `7.3.0` – `7.3.1.2`
  * `7.4.0` – `7.4.7`
  * `7.6.0` – `7.6.4`
  * `7.7.0` – `7.7.11`
  * `10.0.0`

## Detection Methodology (Strictly Passive)

1. Evaluates an inventory-supplied ASA/FTD version (`--version`), supporting both dotted (`9.20.4.34`, `7.4.7`, `10.0.0`) and Cisco parenthesized (`9.20(4)34`, `9.18(4)135`) formats.
2. When no version is supplied, sends strictly read-only HTTP/HTTPS `GET` probes to standard public WebVPN portal endpoints (`/+CSCOE+/logon.html`, `/+CSCOE+/win.js`, `/`) to fingerprint Cisco ASA/FTD VPN portal exposure and extract any exposed version banner.

## Usage

```bash
python3 plugins/cisco_asa_ftd/cisco_asa_ftd_cve_2026_131524_audit.py --target vpn.example.local
python3 plugins/cisco_asa_ftd/cisco_asa_ftd_cve_2026_131524_audit.py --target fw01.example.local --version "ASA 9.20(4)34"
python3 plugins/cisco_asa_ftd/cisco_asa_ftd_cve_2026_131524_audit.py --target ftd01.example.local --version "FTD 7.4.7"
```
