# DrayTek Vigor2960 Firmware Compliance Audit (`CVE-2026-155969` / `CVE-2026-155968` / `CVE-2026-155967` / `CVE-2026-155966`)

Passive, strictly read-only firmware compliance audit plugin for **DrayTek Vigor2960** dual-WAN VPN routers.

## Covered Vulnerabilities (Fixed in Firmware `1.5.1.7`)

| CVE | CVSS v4.0 | Affected Component / Versions | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-155969** | **9.4 (Critical)** | DrayTek Vigor2960 `<= 1.5.1.6` | OS command injection in Switch Management (`setSWMOption` in `/cgi-bin/mainfunction.cgi`). |
| **CVE-2026-155968** | **9.4 (Critical)** | DrayTek Vigor2960 `<= 1.5.1.6` | OS command injection in WLAN profile deletion (`delete_wlan_profile`). |
| **CVE-2026-155967** | **9.4 (Critical)** | DrayTek Vigor2960 `<= 1.5.1.6` | OS command injection in AP Map Deletion Handler (`delete_map_profile`). |
| **CVE-2026-155966** | **9.4 (Critical)** | DrayTek Vigor2960 `<= 1.5.1.6` | OS command injection in AP Map configuration (`set_ap_map_config`). |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied firmware version string (`--version`, e.g., `1.5.1.6`).
2. Scans local device inventory/export manifests (`--project-dir`: `device_info.json`, `firmware.txt`, `inventory.json`, `inventory.yml`, `weblogin.htm`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of passive web UI paths (`/`, `/weblogin.htm`, `/doc/version.txt`).

## Usage

```bash
python3 plugins/draytek_vigor2960/draytek_vigor2960_cve_2026_155969_audit.py --target https://router.example.local
python3 plugins/draytek_vigor2960/draytek_vigor2960_cve_2026_155969_audit.py --target router.example.local --version 1.5.1.6
python3 plugins/draytek_vigor2960/draytek_vigor2960_cve_2026_155969_audit.py --target ./router-inventory --project-dir ./router-inventory
```

## Remediation

1. Upgrade **DrayTek Vigor2960** firmware to **`1.5.1.7`** or later.
2. Disable remote WAN HTTP/HTTPS management and restrict administrative access to trusted management networks or VPN tunnels.
