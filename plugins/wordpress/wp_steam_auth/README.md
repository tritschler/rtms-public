# WordPress WP Steam Auth Compliance Audit (`CVE-2026-133427`)

Passive version compliance audit for **WP Steam Auth** (`wp-steam-auth`).

* **CVE:** `CVE-2026-133427`
* **CVSS v3.1:** `9.8` (`CRITICAL`)
* **Affected Versions:** `<= 0.6.4`
* **Patched Version:** `0.6.5+`
* **Flaw Category:** Authentication bypass due to insufficient OpenID identity validation.

## Usage

```bash
python3 plugins/wordpress/wp_steam_auth/wp_steam_auth_cve_2026_133427_audit.py --target https://wp.example.local
python3 plugins/wordpress/wp_steam_auth/wp_steam_auth_cve_2026_133427_audit.py --target https://wp.example.local --version 0.6.4
```
