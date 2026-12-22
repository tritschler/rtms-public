# Webmin MiniServ PAM Conversation Authentication Bypass Audit (`CVE-2026-156569`)

Passive, strictly read-only version compliance audit plugin for **Webmin** (`miniserv`) administration servers.

## Covered Vulnerability (Fixed in `2.681`)

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-156569** | **9.3 (Critical)** | Webmin `<= 2.680` | `2.681` | Authentication bypass in `miniserv` full PAM conversation login due to improper field parsing when optional PAM conversation modes (`pam_conv=1` / `pamany`) are enabled. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Webmin version string (`--version`, e.g., `2.680`).
2. Scans local Webmin configuration or inventory files (`--project-dir`: `version`, `etc/webmin/version`, `miniserv.conf`, `etc/webmin/miniserv.conf`, `inventory.json`, `inventory.yml`) in read-only mode, flagging `pam_conv=1` and `pamany` indicators if present.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/` and `/session_login.cgi` (default port `10000`) to extract `Server: MiniServ/...` headers or passive HTML version banners.

## Usage

```bash
python3 plugins/webmin_pam_auth/webmin_pam_auth_cve_2026_156569_audit.py --target https://webmin.example.local:10000
python3 plugins/webmin_pam_auth/webmin_pam_auth_cve_2026_156569_audit.py --target webmin.example.local --version 2.680
python3 plugins/webmin_pam_auth/webmin_pam_auth_cve_2026_156569_audit.py --target /etc/webmin --project-dir /etc/webmin
```

## Remediation

1. Upgrade **Webmin** immediately to **`2.681`** or later.
2. Disable optional full PAM conversations (`pam_conv=0` in `/etc/webmin/miniserv.conf`) and restart Webmin if not required.
3. Restrict access to Webmin port `10000` to trusted administrative networks or VPNs.
