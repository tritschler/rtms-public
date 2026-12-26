# RSA Authentication Manager CT-KIP Web Service RCE Audit (`CVE-2026-103052`)

Passive, strictly read-only version compliance audit plugin for **RSA Authentication Manager** (SecurID) enterprise servers.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-103052** | **9.8 (Critical)** | RSA Authentication Manager `< 8.7 SP2 P8`, `8.8 < 8.8 P5`, `8.9 < 8.9 P4` | `8.7 SP2 P8`, `8.8 P5`, `8.9 P4` | Unauthenticated remote code execution chain in the CT-KIP web service (`ctkip-ws`), designed to face untrusted networks without authentication. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied RSA Authentication Manager version string (`--version`, e.g., `'8.9 P3'`, `'8.8 P4'`, `'8.7 SP2 P7'`).
2. Scans local version/inventory files (`--project-dir`: `VERSION`, `version.txt`, `rsa_version.txt`, `config.properties`, `manifest.json`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/console-ims/`, `/sc/`, `/ctkip-ws/`, and `/api/version` (default ports `7004`, `443`, `7072`, `8443`, `80`, `8080`).

## Usage

```bash
python3 plugins/rsa_auth_manager/rsa_auth_manager_cve_2026_103052_audit.py --target https://rsa.example.local:7004
python3 plugins/rsa_auth_manager/rsa_auth_manager_cve_2026_103052_audit.py --target rsa.example.local --version "8.9 P3"
python3 plugins/rsa_auth_manager/rsa_auth_manager_cve_2026_103052_audit.py --target /opt/rsa-inventory --project-dir /opt/rsa-inventory
```

## Remediation

1. Apply **RSA Authentication Manager `8.9 P4`**, **`8.8 P5`**, or **`8.7 SP2 P8`** immediately.
2. Restrict network exposure of the CT-KIP web service (`ctkip-ws`) to authorized provisioning networks where operationally feasible.
