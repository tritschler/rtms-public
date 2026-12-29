# ArangoDB Foxx, Tasks & JWT Compliance Audit (`CVE-2026-161268`)

Passive, strictly read-only version compliance audit plugin for **ArangoDB** database deployments covering **5 critical vulnerabilities** (`CVSS v3.1: 9.8–9.9`).

## Covered Vulnerabilities

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-161268** | **9.9 (Critical)** | `< 3.12.12` | `3.12.12+` | Missing authorization check in `/_admin/foxx/` management actions allowing unrestricted internal JS execution. |
| **CVE-2026-161281** | **9.9 (Critical)** | `< 3.12.11` | `3.12.11+` | `POST /_api/tasks` accepts client-controlled `isSystem` flag without validating an internal caller. |
| **CVE-2026-161273** | **9.9 (Critical)** | `< 3.12.9` | `3.12.9+` | Self-hosted deployments without JS security allowlists permit server-side JS/UDFs unrestricted host file and network access. |
| **CVE-2026-161262** | **9.9 (Critical)** | `3.12.0`–`< 3.12.10`, EOL `3.10`/`3.11` | `3.12.10+` | `/_admin/aardvark/` assigns an internal superuser context prior to authorization checks. |
| **CVE-2026-161269** | **9.8 (Critical)** | `3.12.8`–`< 3.12.11` | `3.12.11+` | ES256 JWT folder mode trusts the token `alg` header and allows EC public-key PEM reuse as an HS256 HMAC secret. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied ArangoDB SemVer version string (`--version`, e.g., `3.12.11` or `3.12.12`).
2. Scans local deployment and dependency manifests (`--project-dir`: `VERSION`, `arangod.conf`, `docker-compose.yml`, `Chart.yaml`, `values.yaml`, `sbom.json`, `.env`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/_api/version`, `/_api/version?details=true`, `/_db/_system/_api/version`, and `/` (default ports `8529`, `8530`, `443`, `8443`, `80`, `8080`).

## Usage

```bash
python3 plugins/arangodb_foxx_tasks_jwt/arangodb_foxx_tasks_jwt_cve_2026_161268_audit.py --target arangodb.example.local
python3 plugins/arangodb_foxx_tasks_jwt/arangodb_foxx_tasks_jwt_cve_2026_161268_audit.py --target arangodb.example.local --version 3.12.11
python3 plugins/arangodb_foxx_tasks_jwt/arangodb_foxx_tasks_jwt_cve_2026_161268_audit.py --target /opt/arangodb --project-dir /opt/arangodb
```

## Remediation

1. Upgrade **ArangoDB** to **`3.12.12`** or later across all coordinators, DB-Servers, and container images.
2. Migrate EOL `3.10.x` and `3.11.x` deployments to `3.12.12+`.
