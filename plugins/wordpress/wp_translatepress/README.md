# WordPress TranslatePress Compliance Audit (`CVE-2026-156503`)

Passive version compliance audit for **TranslatePress – Translate Multilingual sites with AI Translation** (`translatepress-multilingual`) WordPress plugin.

* **CVE:** `CVE-2026-156503`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 3.4.3`
* **Patched Version:** `3.4.4+`
* **Flaw Category:** Sensitive information exposure via `trp-ajax.php` (`language` parameter) allowing unauthenticated extraction of password reset links and account takeover.

## Usage

```bash
python3 plugins/wordpress/wp_translatepress/wp_translatepress_cve_2026_156503_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_translatepress/wp_translatepress_cve_2026_156503_audit.py --target https://wp.example.local --version 3.4.3
python3 plugins/wordpress/wp_translatepress/wp_translatepress_cve_2026_156503_audit.py --target /var/www/html --project-dir /var/www/html
```
