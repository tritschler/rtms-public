# PHP December 2026 Multi-CVE Critical Compliance Audit (`CVE-2026-151070` / `CVE-2026-150630` / `CVE-2026-151113` / `CVE-2026-150691` / `CVE-2026-128988`)

Passive version compliance audit plugin for **PHP** (`apache2handler`, PHP-FPM, OPcache JIT, `mysqlnd`, and core shell escaping).

## Covered Vulnerabilities

| CVE | CVSS v4.0 | Affected Versions | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-151070** | **9.3 (Critical)** | `< 8.2.37`, `8.3.x < 8.3.38`, `8.4.x < 8.4.29`, `8.5.x < 8.5.14`, `8.6.x < 8.6.1` | MySQL native driver (`mysqlnd`) string escaping bypass with `gb18030` charset leading to SQL injection. |
| **CVE-2026-150630** | **9.2 (Critical)** | `< 8.2.37`, `8.3.x < 8.3.38`, `8.4.x < 8.4.29`, `8.5.x < 8.5.14`, `8.6.x < 8.6.1` | PHP Apache module (`apache2handler`) memory corruption after an included script is aborted. |
| **CVE-2026-151113** | **9.2 (Critical)** | `< 8.2.37`, `8.3.x < 8.3.38`, `8.4.x < 8.4.29`, `8.5.x < 8.5.14`, `8.6.x < 8.6.1` | PHP Apache module (`apache2handler`) use-after-free during internal redirects. |
| **CVE-2026-150691** | **9.2 (Critical)** | `< 8.2.37`, `8.3.x < 8.3.38`, `8.4.x < 8.4.29`, `8.5.x < 8.5.14`, `8.6.x < 8.6.1` | OPcache JIT memory corruption in shared memory after a compiling process terminates. |
| **CVE-2026-128988** | **9.2 (Critical)** | `< 8.2.37`, `8.3.x < 8.3.38`, `8.4.x < 8.4.29`, `8.5.x < 8.5.14`, `8.6.x < 8.6.1` | Shell escaping bypass with legacy multibyte charsets leading to command injection. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied version string (`--version`, e.g., from `php -v`).
2. Scans local deployment manifests (`--project-dir`: `Dockerfile`, `docker-compose.yml`, `.php-version`, `php.ini`) in read-only mode to extract pinned PHP versions and SAPI/OPcache JIT indicators.
3. Sends a non-intrusive `HEAD`/`GET` request to `/` to inspect passive `X-Powered-By` and `Server` response headers when auditing a live web endpoint.

## Usage

```bash
python3 plugins/php_core/php_core_cve_2026_151070_audit.py --target https://app.example.local
python3 plugins/php_core/php_core_cve_2026_151070_audit.py --target app.example.local --version 8.4.28
python3 plugins/php_core/php_core_cve_2026_151070_audit.py --target ./deploy/app --project-dir ./deploy/app
```
