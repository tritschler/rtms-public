# Proxmox VE SDN `libpve-network-api-perl` Command Injection Audit (`CVE-2026-158251`)

Passive, strictly read-only version compliance audit plugin for **Proxmox Virtual Environment (VE)** cluster nodes.

## Covered Vulnerability (Fixed in `1.6.16`)

| CVE | CVSS v4.0 | Affected Package & Versions | Patched Version | Summary |
| :--- | :---: | :--- | :---: | :--- |
| **CVE-2026-158251** | **9.4 (Critical)** | `libpve-network-api-perl < 1.6.16` | `1.6.16` | OS command injection in Proxmox VE SDN subnet identifier parsing (`ifupdown2` route/SNAT lines) allowing `PVESDNAdmin` users to execute root commands across cluster nodes. |

## Detection Methodology (Strictly Passive)

1. Evaluates a supplied `libpve-network-api-perl` version string (`--version`, e.g., `1.6.15`).
2. Inspects local Debian `dpkg` status or package inventory files (`--project-dir`: `status`, `var/lib/dpkg/status`, `dpkg_status.txt`, `pveversion.txt`, `packages.txt`, `inventory.json`, `inventory.yml`, `version`) in read-only mode.
3. Performs non-intrusive HTTPS `GET` inspection of `/api2/json/version` and `/` on port `8006` to identify Proxmox VE nodes (note: because unauthenticated `/api2/json/version` only discloses `pve-manager`, exact `libpve-network-api-perl` compliance requires local `--project-dir` or `--version` when not exposed).

## Usage

```bash
python3 plugins/proxmox_ve/proxmox_ve_cve_2026_158251_audit.py --target https://pve.example.local:8006
python3 plugins/proxmox_ve/proxmox_ve_cve_2026_158251_audit.py --target pve.example.local --version 1.6.15
python3 plugins/proxmox_ve/proxmox_ve_cve_2026_158251_audit.py --target /var/lib/dpkg --project-dir /var/lib/dpkg
```

## Remediation

1. Upgrade **`libpve-network-api-perl`** to **`1.6.16`** or later on all Proxmox VE cluster nodes (`apt update && apt dist-upgrade`).
2. Audit Proxmox VE users and API tokens to restrict the `PVESDNAdmin` role strictly to trusted administrators.
