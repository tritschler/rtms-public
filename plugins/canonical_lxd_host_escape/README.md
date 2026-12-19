# Canonical LXD 9-CVE Host Escape & Isolation Bypass Compliance Audit (`CVE-2026-153047` – `CVE-2026-153056` / `CVE-2026-127164`)

Passive version compliance audit plugin for **Canonical LXD** container and virtual machine management servers.

## Covered Vulnerabilities (Fixed in `4.0.18`, `5.0.14`, `5.21.12`, and `6.10.4`)

| CVE | CVSS v3.1 | Affected Branches | Summary |
| :--- | :---: | :--- | :--- |
| **CVE-2026-153047** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Improper authorization in OVN network configuration allowing IP/BGP hijacking. |
| **CVE-2026-153056** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Improper authorization and race conditions in restricted project validation. |
| **CVE-2026-153034** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | OS command injection in `xtables` firewall rule teardown. |
| **CVE-2026-153051** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Improper privilege management and symlink following in disk/idmap handling. |
| **CVE-2026-153050** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Improper authorization in network device (NIC) handling. |
| **CVE-2026-127164** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Missing authorization in unrestricted profile propagation to restricted projects. |
| **CVE-2026-153033** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Incorrect permission assignment in migration `rsync` receiver. |
| **CVE-2026-153054** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Path traversal, symlink following, and race conditions in imports/migrations. |
| **CVE-2026-153053** | **9.9 (Critical)** | `< 4.0.18`, `< 5.0.14`, `< 5.21.12`, `< 6.10.4` | Improper authentication, authorization, and certificate validation bypassing project isolation. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied LXD version string (`--version`, e.g., `5.21.11` or `6.10.3`).
2. Scans local manifests (`--project-dir`: `lxd-1.0.json`, `snap.yaml`, `lxd.yaml`, `preseed.yaml`, `docker-compose.yml`) in read-only mode.
3. Sends a non-intrusive HTTPS `GET /1.0` request to the LXD REST API (default port `8443`) to extract `environment.server_version`.

## Usage

```bash
python3 plugins/canonical_lxd_host_escape/canonical_lxd_host_escape_cve_2026_153047_audit.py --target https://lxd-host.example.local:8443
python3 plugins/canonical_lxd_host_escape/canonical_lxd_host_escape_cve_2026_153047_audit.py --target lxd-host.example.local --version 5.21.11
python3 plugins/canonical_lxd_host_escape/canonical_lxd_host_escape_cve_2026_153047_audit.py --target ./lxd-config --project-dir ./lxd-config
```
