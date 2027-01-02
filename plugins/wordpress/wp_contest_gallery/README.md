# WordPress Contest Gallery Compliance Audit (`CVE-2026-160013`)

Passive version compliance audit for **Contest Gallery** (`contest-gallery`) WordPress plugin.

* **CVE:** `CVE-2026-160013`
* **CVSS v3.1:** `9.9` (`CRITICAL`)
* **Affected Versions:** `< 35.0.3`
* **Patched Version:** `35.0.3+`
* **Flaw Category:** Improper control of generation of code ('Code Injection') allowing Remote Code Inclusion.

## Usage

```bash
python3 plugins/wordpress/wp_contest_gallery/wp_contest_gallery_cve_2026_160013_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_contest_gallery/wp_contest_gallery_cve_2026_160013_audit.py --target https://wp.example.local --version 35.0.2
python3 plugins/wordpress/wp_contest_gallery/wp_contest_gallery_cve_2026_160013_audit.py --target /var/www/html --project-dir /var/www/html
```
