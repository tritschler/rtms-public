# Snipe-IT Remote-User Auth Bypass & CSS Sanitizer Compliance Audit (`CVE-2026-156125` / `CVE-2026-156144`)

Passive, strictly read-only version compliance audit plugin for **Grokability Snipe-IT** IT asset management servers.

## Covered Vulnerabilities (Fixed in Snipe-IT `8.8.1`)

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-156125** | **9.3 (Critical)** | Snipe-IT `< 8.8.1` | `8.8.1` | Authentication bypass in `LoginController::loginViaRemoteUser` when `login_remote_user_header_name` uses an `HTTP_`-prefixed header. |
| **CVE-2026-156144** | **9.3 (Critical)** | Snipe-IT `< 8.8.1` | `8.8.1` | CSS sanitizer bypass in `show_custom_css()` via `image-set()` and `image()` functions. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Snipe-IT version string (`--version`, e.g., `8.8.0`).
2. Scans local application/inventory manifests (`--project-dir`: `version.json`, `composer.json`, `inventory.json`, `inventory.yml`, `config/version.php`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/login`, `/`, and `/api/v1/version` to extract footer/metadata version strings.

## Usage

```bash
python3 plugins/snipe_it_auth_bypass/snipe_it_auth_bypass_cve_2026_156125_audit.py --target https://assets.example.local
python3 plugins/snipe_it_auth_bypass/snipe_it_auth_bypass_cve_2026_156125_audit.py --target assets.example.local --version 8.8.0
python3 plugins/snipe_it_auth_bypass/snipe_it_auth_bypass_cve_2026_156125_audit.py --target ./snipeit-app --project-dir ./snipeit-app
```

## Remediation

1. Upgrade **Snipe-IT** to **`8.8.1`** or later.
2. Disable remote-user header authentication if not required, and ensure reverse proxies strip client-supplied authentication headers.
