# Apple macOS — Critical Validation & Path Handling Compliance Audit (`CVE-2026-145393` / `CVE-2026-132473`)

## Overview
Passive, strictly read-only OS version compliance plugin for **Apple macOS** covering **2 critical vulnerabilities** (`CVSS v3.1: 9.8`):
- `CVE-2026-145393` (`CVSS 9.8`): Input validation issue resolved in **macOS Sequoia `15.8.4`**, **macOS Tahoe `26.7.4`**, and **macOS Golden Gate `27.3`**.
- `CVE-2026-132473` (`CVSS 9.8`): Path handling validation issue resolved in **macOS Golden Gate `27.3`**.

## Affected & Patched Versions
| macOS Release Branch | Covered CVEs | CVSS v3.1 | Affected Versions | Patched Version |
| :--- | :---: | :---: | :--- | :---: |
| macOS Sequoia `15.x` | `CVE-2026-145393` | `9.8` | `< 15.8.4` | `15.8.4` |
| macOS Tahoe `26.x` | `CVE-2026-145393` | `9.8` | `< 26.7.4` | `26.7.4` |
| macOS Golden Gate `27.x` | `CVE-2026-145393`, `CVE-2026-132473` | `9.8` | `< 27.3` | `27.3` |

## Passive Audit Methodology
This plugin performs strictly read-only compliance verification either by evaluating an MDM/inventory-supplied `--version` string or, when auditing `localhost`, by reading `/System/Library/CoreServices/SystemVersion.plist` using Python's standard `plistlib` module. It never spawns subprocesses or modifies system state.

## Usage
```bash
python3 plugins/apple_macos/apple_macos_cve_2026_145393_audit.py --target localhost
python3 plugins/apple_macos/apple_macos_cve_2026_145393_audit.py --target macbook-asset-01 --version 15.8.3
python3 plugins/apple_macos/apple_macos_cve_2026_145393_audit.py --target macbook-asset-02 --version "macOS Golden Gate 27.2"
```
