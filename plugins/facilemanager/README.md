# facileManager Client Registration SQL Injection Compliance Audit (`CVE-2026-159443`)

Passive, strictly read-only version compliance audit plugin for **facileManager** modular server management web applications.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-159443** | **10.0 (Critical)** | facileManager `< 6.0.11` | `6.0.11` | Unauthenticated SQL injection vulnerability in `admin-servers.php` client registration allowing unauthorized database reads and server activation. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied facileManager version string (`--version`, e.g., `6.0.10`).
2. Scans local facileManager installation files (`--project-dir`: `VERSION`, `fm-modules/facileManager/variables.inc.php`, `variables.inc.php`, `config.inc.php`, `docker-compose.yml`, `composer.json`, `inventory.json`, `inventory.yml`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/index.php`, and `/login.php` (default ports `443`, `80`, `8080`, `8443`) to extract facileManager version metadata without submitting `POST` requests or modifying server state.

## Usage

```bash
python3 plugins/facilemanager/facilemanager_cve_2026_159443_audit.py --target https://fm.example.local
python3 plugins/facilemanager/facilemanager_cve_2026_159443_audit.py --target fm.example.local --version 6.0.10
python3 plugins/facilemanager/facilemanager_cve_2026_159443_audit.py --target /var/www/facileManager --project-dir /var/www/facileManager
```

## Remediation

1. Upgrade **facileManager** immediately to **`6.0.11`** or later.
2. Rotate the account key, review registered client servers in `admin-servers.php`, and rotate stored SSH keys or credential hashes if exposed.
