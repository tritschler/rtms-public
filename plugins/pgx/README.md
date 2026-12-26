# jackc/pgx PostgreSQL Driver TLS Certificate Validation Audit (`CVE-2026-160082`)

Passive, strictly read-only version compliance audit plugin for the **jackc/pgx** (`github.com/jackc/pgx/v5`) Go PostgreSQL driver and toolkit.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-160082** | **9.1 (Critical)** | `jackc/pgx` `5.0.0`–`5.13.x` (`< 5.14.0`) | `5.14.0` | Improper certificate host validation in `configTLS()` (`pgconn/config.go`) when `sslmode=verify-ca` is used without a root certificate, allowing server impersonation with any publicly trusted certificate. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `jackc/pgx` version string (`--version`, e.g., `5.13.0`).
2. Scans local Go dependency manifests and SBOMs (`--project-dir`: `go.mod`, `go.sum`, `go.work`, `vendor/modules.txt`, `sbom.json`, `cyclonedx.json`, `spdx.json`, `.env`, `config.yaml`) or compiled Go binary buildinfo metadata in strictly read-only mode.
3. Optionally performs non-intrusive HTTP/HTTPS `GET` inspection of `/sbom.json`, `/debug/buildinfo`, `/metrics`, and `/version` (default ports `443`, `8080`, `80`, `8443`, `9090`).

## Usage

```bash
python3 plugins/pgx/pgx_cve_2026_160082_audit.py --target /opt/my-go-service --project-dir /opt/my-go-service
python3 plugins/pgx/pgx_cve_2026_160082_audit.py --target my-go-service --version 5.13.0
python3 plugins/pgx/pgx_cve_2026_160082_audit.py --target https://service.example.local
```

## Remediation

1. Upgrade `github.com/jackc/pgx/v5` to **`v5.14.0`** or later in `go.mod` and rebuild affected Go services.
2. When using `sslmode=verify-ca` or `sslmode=verify-full`, explicitly configure a trusted CA root certificate (`sslrootcert`).
