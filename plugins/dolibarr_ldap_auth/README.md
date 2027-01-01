# Dolibarr ERP CRM LDAP Authentication Bypass Audit (`CVE-2026-163740`)

Passive, strictly read-only version compliance audit plugin for **Dolibarr ERP CRM** deployments (`CVE-2026-163740`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-163740` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** Dolibarr ERP CRM `8.0.0` through `24.0.4`
- **Patched Version:** `24.0.5+`
- **Flaw Category:** Authentication bypass in `check_user_password_ldap()` allowing login with an empty password when LDAP directories treat empty-password binds as unauthenticated success (via WebDAV, SOAP, or OpenID-enabled logins).

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Dolibarr version (`--version`, e.g. `24.0.4`).
2. Scans local deployment/configuration files (`--project-dir`: `htdocs/filefunc.inc.php`, `htdocs/conf/conf.php`, `VERSION`, `docker-compose.yml`, `sbom.json`) in strictly read-only mode and reports LDAP authentication indicators.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/index.php`, and `/htdocs/index.php` (default ports `443`, `80`, `8080`, `8443`).

## Usage

```bash
python3 plugins/dolibarr_ldap_auth/dolibarr_ldap_auth_cve_2026_163740_audit.py --target https://erp.example.com
python3 plugins/dolibarr_ldap_auth/dolibarr_ldap_auth_cve_2026_163740_audit.py --target erp.example.com --version 24.0.4
python3 plugins/dolibarr_ldap_auth/dolibarr_ldap_auth_cve_2026_163740_audit.py --target /var/www/dolibarr --project-dir /var/www/dolibarr
```

## Remediation

Upgrade **Dolibarr ERP CRM** immediately to **`24.0.5`** or later and disable anonymous/empty-password LDAP binds on directory servers.
