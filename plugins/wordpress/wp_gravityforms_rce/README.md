# WordPress Gravity Forms RCE Compliance Audit (`CVE-2026-121566`)

Passive version compliance audit for **Gravity Forms** (`gravityforms`).

* **CVE:** `CVE-2026-121566`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 3.2.2`
* **Patched Version:** `3.2.3+`
* **Flaw Category:** Remote Code Execution due to insufficient authorization/validation in legacy REST API v1 and path canonicalization in `copy_post_image`.

## Usage

```bash
python3 plugins/wordpress/wp_gravityforms_rce/wp_gravityforms_rce_cve_2026_121566_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_gravityforms_rce/wp_gravityforms_rce_cve_2026_121566_audit.py --target https://wp.example.local --version 3.2.2
```
