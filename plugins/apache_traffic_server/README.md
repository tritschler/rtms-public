# Apache Traffic Server Multi-CVE Critical Compliance Audit (`CVE-2026-150536` / `CVE-2026-150531` / `CVE-2026-150537` / `CVE-2026-150549` / `CVE-2026-150532` / `CVE-2026-150523`)

Passive version compliance audit plugin for **Apache Traffic Server (ATS)** reverse proxies and HTTP caching servers.

## Covered Vulnerabilities (Fixed in `9.2.17+` and `10.2.2+`)

| CVE | CVSS v4.0 | Affected Versions | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-150536** | **9.2 (Critical)** | `9.0.0–9.2.16`, `10.0.0–10.1.5`, `10.2.0–10.2.1` | Header name hash/length collision enabling HTTP request smuggling. |
| **CVE-2026-150531** | **9.2 (Critical)** | `9.0.0–9.2.16`, `10.0.0–10.1.5`, `10.2.0–10.2.1` | Stack buffer overflow when caching an oversized OCSP response with OCSP stapling enabled. |
| **CVE-2026-150537** | **9.1 (Critical)** | `9.0.0–9.2.16`, `10.0.0–10.1.5`, `10.2.0–10.2.1` | Origin TLS certificate validation bypass when DNS `subjectAltName` mismatches but Common Name matches. |
| **CVE-2026-150549** | **9.2 (Critical)** | `10.0.0–10.1.5`, `10.2.0–10.2.1` | Stack buffer overflow in experimental `stale_response` plugin. |
| **CVE-2026-150532** | **9.2 (Critical)** | `10.0.0–10.1.5`, `10.2.0–10.2.1` | Out-of-bounds stack write in `prefetch` plugin. |
| **CVE-2026-150523** | **9.2 (Critical)** | `10.0.0–10.1.5`, `10.2.0–10.2.1` | Memory management and concurrency defects in experimental `wasm` plugin. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied version string (`--version`, e.g., from `traffic_server -V`).
2. Scans local deployment/configuration manifests (`--project-dir`: `Dockerfile`, `docker-compose.yml`, `plugin.config`, `records.yaml`, `records.config`) in read-only mode to extract image versions and plugin/OCSP configuration context.
3. Sends a non-intrusive `HEAD`/`GET` request to `/` to inspect passive `Server` (`ATS/...`) and `Via` (`ApacheTrafficServer/...`) headers.

## Usage

```bash
python3 plugins/apache_traffic_server/apache_traffic_server_cve_2026_150536_audit.py --target https://edge.example.local
python3 plugins/apache_traffic_server/apache_traffic_server_cve_2026_150536_audit.py --target edge.example.local --version 10.2.1
python3 plugins/apache_traffic_server/apache_traffic_server_cve_2026_150536_audit.py --target ./deploy/ats --project-dir ./deploy/ats
```
