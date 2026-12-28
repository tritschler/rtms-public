# Pexip Infinity RCE Compliance Audit (`CVE-2026-138599`)

Passive, strictly read-only version compliance audit plugin for **Pexip Infinity** enterprise video conferencing Management and Conferencing Nodes.

## Covered Vulnerability

| CVE | CVSS v3.1 | Affected Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-138599** | **9.8 (Critical)** | Pexip Infinity `< 41.2` and `42.0` | `41.2+` / `42.1+` | Improper input validation allows a remote attacker to execute code remotely as an unprivileged user on a Pexip Infinity Conferencing Node. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied Pexip Infinity version string (`--version`, e.g., `41.1` or `42.0`).
2. Scans local deployment/inventory manifests (`--project-dir`: `VERSION`, `pexip.conf`, `inventory.json`, `inventory.yml`, `docker-compose.yml`, `sbom.json`, `.env`) in strictly read-only mode.
3. Performs non-intrusive HTTP/HTTPS `GET` inspection of `/api/client/v2/status`, `/api/admin/status/v1/management_vm/`, `/api/admin/status/v1/worker_vm/`, `/version`, `/status`, and `/` (default ports `443`, `8443`, `80`).

## Usage

```bash
python3 plugins/pexip_infinity/pexip_infinity_cve_2026_138599_audit.py --target https://conf.example.local
python3 plugins/pexip_infinity/pexip_infinity_cve_2026_138599_audit.py --target conf.example.local --version 42.0
python3 plugins/pexip_infinity/pexip_infinity_cve_2026_138599_audit.py --target /opt/pexip-inventory --project-dir /opt/pexip-inventory
```

## Remediation

1. Upgrade **Pexip Infinity** to **`41.2`** (for `41.x` deployments) or **`42.1`** or later (for `42.x` deployments).
2. Apply updates across both the Management Node and all Conferencing Nodes, and review node integrity and access logs.
