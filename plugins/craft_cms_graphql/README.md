# Craft CMS GraphQL `RelationArgumentHandler` Audit (`CVE-2026-163604`)

Passive, strictly read-only version compliance audit plugin for **Craft CMS** deployments (`CVE-2026-163604`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-163604` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** Craft CMS `5.0.0` to `< 5.12.9` (`5.12.8`) and `6.0.0-alpha.x` / `6.0.0-beta.1` to `< 6.0.0-beta.7` (`6.0.0-beta.6`)
- **Patched Versions:** `5.12.9+` / `6.0.0-beta.7+`
- **Flaw Category:** Improper validation of GraphQL `relatedTo*` criteria arguments in `RelationArgumentHandler::getIds()` when Dev Mode is disabled, exposing `/actions/graphql/api` to unsafe query method invocation.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Craft CMS version (`--version`, e.g. `5.12.8` or `6.0.0-beta.6`).
2. Scans local deployment/manifest files (`--project-dir`: `composer.lock`, `composer.json`, `VERSION`, `config/general.php`, `.env`, `docker-compose.yml`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/admin/login`, and `/index.php?p=admin/login` (default ports `443`, `80`, `8080`, `8443`, `8000`, `3000`).

## Usage

```bash
python3 plugins/craft_cms_graphql/craft_cms_graphql_cve_2026_163604_audit.py --target https://cms.example.com
python3 plugins/craft_cms_graphql/craft_cms_graphql_cve_2026_163604_audit.py --target cms.example.com --version 5.12.8
python3 plugins/craft_cms_graphql/craft_cms_graphql_cve_2026_163604_audit.py --target /var/www/craft --project-dir /var/www/craft
```

## Remediation

Upgrade **Craft CMS** immediately to **`5.12.9`** or **`6.0.0-beta.7`** (or later).
