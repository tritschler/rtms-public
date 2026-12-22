# WordPress Bricksforge Compliance Audit (`CVE-2026-147724`)

Passive version compliance audit for **Bricksforge** (`bricksforge`) WordPress plugin.

* **CVE:** `CVE-2026-147724`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 4.1.0`
* **Patched Version:** `4.1.1+`
* **Flaw Category:** Unauthenticated arbitrary file upload via unvalidated archive extraction in the 3D Model element hook.

## Usage

```bash
python3 plugins/wordpress/wp_bricksforge/wp_bricksforge_cve_2026_147724_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_bricksforge/wp_bricksforge_cve_2026_147724_audit.py --target https://wp.example.local --version 4.1.0
python3 plugins/wordpress/wp_bricksforge/wp_bricksforge_cve_2026_147724_audit.py --target /var/www/html --project-dir /var/www/html
```
