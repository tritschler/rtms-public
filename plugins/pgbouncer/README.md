# PgBouncer Multi-CVE Critical Compliance Audit (`CVE-2026-145683` / `CVE-2026-145680` / `CVE-2026-145679` / `CVE-2026-145678`)

Passive version compliance audit plugin for **PgBouncer** connection poolers for PostgreSQL.

## Covered Vulnerabilities (Fixed in PgBouncer `1.26.2+`)

| CVE | CVSS v3.1 | Affected Versions | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-145683** | **9.9 (Critical)** | `< 1.26.2` | Premature server connection release in transaction/statement pooling mode risking cross-session query execution. |
| **CVE-2026-145680** | **9.8 (Critical)** | `< 1.26.2` | Empty-password SCRAM login accepted for accounts with an empty stored password. |
| **CVE-2026-145679** | **9.8 (Critical)** | `1.25.0` – `1.26.1` | Incorrect HBA rule evaluation for replication connections when LDAP rules exist for non-replication connections. |
| **CVE-2026-145678** | **9.1 (Critical)** | `1.6.0` – `1.26.1` | NULL password returned by `auth_query` stored and accepted as `"md5"`. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied version (`--version`, e.g., from `pgbouncer --version` or `SHOW VERSION;`).
2. Scans local deployment manifests (`--project-dir`: `pgbouncer.ini`, `Dockerfile`, `docker-compose.yml`, `Chart.yaml`, `values.yaml`) in read-only mode to extract pinned image tags/versions and configuration context (`pool_mode`, `auth_type`, `auth_query`).
3. Performs a non-intrusive PostgreSQL wire-protocol `SSLRequest` capability probe on port `6432` when auditing a live endpoint without a supplied version (never attempts authentication).

## Usage

```bash
python3 plugins/pgbouncer/pgbouncer_cve_2026_145683_audit.py --target pgbouncer.internal --version 1.26.1
python3 plugins/pgbouncer/pgbouncer_cve_2026_145683_audit.py --target ./deploy/pgbouncer --project-dir ./deploy/pgbouncer
python3 plugins/pgbouncer/pgbouncer_cve_2026_145683_audit.py --target 10.0.0.15 --port 6432
```
