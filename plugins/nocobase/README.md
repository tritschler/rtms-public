# NocoBase Repository Collection Authorization Bypass Audit (`CVE-2026-163905`)

Passive, strictly read-only version compliance audit plugin for **NocoBase** deployments (`CVE-2026-163905`, `CVSS v4.0: 9.3`, Critical).

## Vulnerability Summary

- **CVE:** `CVE-2026-163905` (`CVSS v4.0: 9.3`, Critical)
- **Affected Versions:** NocoBase `< 2.2.59`
- **Patched Version:** `2.2.59+`
- **Flaw Category:** Incorrect authorization in the `@nocobase/database` Repository allowing authenticated users (including self-sign-up users) to override collection targets (`targetCollection` / `values.__collection`), read unauthorized collections, and escalate privileges to administrator.

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied NocoBase version (`--version`, e.g. `2.2.58` or `nocobase/nocobase:2.2.58`).
2. Scans local deployment/manifest files (`--project-dir`: `package.json`, `lerna.json`, `docker-compose.yml`, `Dockerfile`, `.env`, `sbom.json`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/app:getInfo`, `/api/app:getLang`, `/`, and `/admin` (default ports `13000`, `443`, `80`, `8080`, `8443`, `3000`).

## Usage

```bash
python3 plugins/nocobase/nocobase_cve_2026_163905_audit.py --target https://nocobase.example.com
python3 plugins/nocobase/nocobase_cve_2026_163905_audit.py --target nocobase.example.com --version 2.2.58
python3 plugins/nocobase/nocobase_cve_2026_163905_audit.py --target /opt/nocobase --project-dir /opt/nocobase
```

## Remediation

Upgrade **NocoBase** immediately to **`2.2.59`** or later, and audit existing user accounts and role assignments for unauthorized changes.
