# Sonatype Nexus Repository 3 Bearer Token Invalidation Audit (`CVE-2026-154392`)

Passive, strictly read-only version compliance audit plugin for **Sonatype Nexus Repository 3** artifact management servers.

## Covered Vulnerability (Fixed in `3.99.0`)

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-154392** | **9.1 (Critical)** | Nexus Repository `3.0.0` – `3.98.x` (`< 3.99.0`) | `3.99.0` | Format-specific bearer tokens are not properly invalidated when a local user account is deleted, allowing reuse if a new account with the same user ID is created later. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Nexus Repository 3 version string (`--version`, e.g., `3.98.0`).
2. Scans local installation or inventory files (`--project-dir`: `version.json`, `inventory.json`, `inventory.yml`, `docker-compose.yml`, `pom.xml`, `etc/karaf/system.properties`, `bin/nexus.vmoptions`) in read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/`, `/service/rest/v1/status`, `/service/rest/v1/status/writable`, and `/service/rest/swagger.json` to extract `Server: Nexus/...` headers or passive version metadata.

## Usage

```bash
python3 plugins/nexus_repository_token_invalidation/nexus_repository_token_invalidation_cve_2026_154392_audit.py --target https://nexus.example.local
python3 plugins/nexus_repository_token_invalidation/nexus_repository_token_invalidation_cve_2026_154392_audit.py --target nexus.example.local --version 3.98.0
python3 plugins/nexus_repository_token_invalidation/nexus_repository_token_invalidation_cve_2026_154392_audit.py --target /opt/sonatype/nexus --project-dir /opt/sonatype/nexus
```

## Remediation

1. Upgrade **Sonatype Nexus Repository 3** to **`3.99.0`** or later.
2. Until upgraded, avoid recreating local user accounts with previously deleted user IDs and revoke active format-specific bearer tokens prior to account deletion.
