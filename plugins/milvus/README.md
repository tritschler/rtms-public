# Milvus Management Config Alteration Authentication Audit (`CVE-2026-158813`)

Passive, strictly read-only version compliance audit plugin for **Milvus** vector database clusters.

## Covered Vulnerability

| CVE | CVSS v4.0 | Affected Versions | Patched Versions | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-158813** | **9.3 (Critical)** | Milvus `2.6.16` – `2.6.24` (`< 2.6.25`), `3.0.0` – `3.0.2` (`< 3.0.3`) | `2.6.25`, `3.0.3` | Missing authentication in `HandleAlterConfig()` allows unauthenticated callers reaching management port `9091` (`/management/config/alter`) to write arbitrary `etcd` configuration keys. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Milvus version string (`--version`, e.g., `2.6.20`).
2. Scans local Milvus installation or deployment files (`--project-dir`: `VERSION`, `milvus.yaml`, `configs/milvus.yaml`, `values.yaml`, `docker-compose.yml`, `go.mod`, `inventory.json`, `inventory.yml`) in read-only mode, recording `managementMetricsOnly`, `adminAuthEnabled`, and `authorizationEnabled` posture indicators.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/metrics`, `/healthz`, and `/api/v1/health` (default management port `9091`) to extract `milvus_build_info` version metadata.

## Usage

```bash
python3 plugins/milvus/milvus_cve_2026_158813_audit.py --target http://milvus.example.local:9091
python3 plugins/milvus/milvus_cve_2026_158813_audit.py --target milvus.example.local --version 2.6.20
python3 plugins/milvus/milvus_cve_2026_158813_audit.py --target /etc/milvus --project-dir /etc/milvus
```

## Remediation

1. Upgrade **Milvus** immediately to **`2.6.25`** (for `2.6.x`) or **`3.0.3`** (for `3.0.x`) or later.
2. Enable `common.security.managementMetricsOnly: true` (`2.6.25+`) or `common.security.adminAuthEnabled: true` (`3.0.3+`) and restart the nodes.
3. Restrict network access to management port `9091` to trusted internal monitoring only.
