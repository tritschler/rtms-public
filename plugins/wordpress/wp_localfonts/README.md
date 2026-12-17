# WordPress LocalFonts Compliance Audit (`CVE-2026-141463`)

Passive version compliance audit for **LocalFonts** (`localfonts`).

* **CVE:** `CVE-2026-141463`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 2.0.1`
* **Patched Version:** `2.0.2+`
* **Flaw Category:** Arbitrary file upload due to insufficient URL host, extension, and MIME validation.

## Usage

```bash
python3 plugins/wordpress/wp_localfonts/wp_localfonts_cve_2026_141463_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_localfonts/wp_localfonts_cve_2026_141463_audit.py --target https://wp.example.local --version 2.0.1
```
