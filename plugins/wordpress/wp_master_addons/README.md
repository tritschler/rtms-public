# WordPress Master Addons for Elementor Compliance Audit (`CVE-2026-150559`)

Passive version compliance audit for **Pixar Labs Master Addons for Elementor** (`master-addons`).

* **CVE:** `CVE-2026-150559`
* **CVSS v3.1:** `9.9` (`CRITICAL`)
* **Affected Versions:** `< 3.2.9` (`<= 3.2.8`)
* **Patched Version:** `3.2.9+`
* **Flaw Category:** Unrestricted upload of file with dangerous type.

## Usage

```bash
python3 plugins/wordpress/wp_master_addons/wp_master_addons_cve_2026_150559_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_master_addons/wp_master_addons_cve_2026_150559_audit.py --target https://wp.example.local --version 3.2.8
```
