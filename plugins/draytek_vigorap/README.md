# DrayTek VigorAP (DrayOS5) Firmware Compliance Audit (`CVE-2026-89014` / `CVE-2026-89015`)

Passive, strictly read-only firmware compliance audit plugin for **DrayTek VigorAP 805, 905, and 962C** access points running **DrayOS5**.

## Covered Vulnerabilities

| CVE | CVSS v4.0 | Affected Models & Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-89014** | **9.3 (Critical)** | VigorAP 805, 905, 962C (DrayOS5 `< 5.1.2`) | `5.1.2+` | Unauthenticated OS command injection in `json_proc` handler of `libseeds.so`. |
| **CVE-2026-89015** | **9.3 (Critical)** | VigorAP 805, 905, 962C (DrayOS5 `< 5.1.2`) | `5.1.2+` | Authentication bypass in `/cgi-bin/webproc.cgi` allowing administrative session creation. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied firmware version string (`--version`, e.g., `5.1.1` or `VigorAP 905 5.1.1`) with optional `--model`.
2. Scans local inventory/config export files (`--project-dir`: `VERSION`, `firmware.txt`, `device_info.json`, `sbom.json`, `inventory.json`, `.env`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/weblogin.htm`, `/cgi-bin/wlogin.cgi`, and `/doc/version.txt` (default ports `443`, `80`, `8443`, `8080`). Never interacts with `/cgi-bin/webproc.cgi`.

## Usage

```bash
python3 plugins/draytek_vigorap/draytek_vigorap_cve_2026_89014_audit.py --target https://ap.example.local
python3 plugins/draytek_vigorap/draytek_vigorap_cve_2026_89014_audit.py --target ap.example.local --version "VigorAP 905 5.1.1"
python3 plugins/draytek_vigorap/draytek_vigorap_cve_2026_89014_audit.py --target /opt/ap-inventory --project-dir /opt/ap-inventory
```

## Remediation

1. Upgrade **DrayTek VigorAP 805, 905, and 962C** running DrayOS5 to firmware **`5.1.2`** or later.
2. Restrict web management interface access to trusted management VLANs.
