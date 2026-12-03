# Docker MCP Gateway — CVE-2026-76092 & CVE-2026-76099 Passive Version Compliance Audit

## Overview
Passive, strictly read-only compliance plugin verifying whether a **Docker MCP Gateway** deployment is affected by:
* **CVE-2026-76092** (`CVSS v4.0: 9.2`, Critical): Missing bearer-token authentication middleware in container mode (`0.25.0` to `< 0.43.1`).
* **CVE-2026-76099** (`CVSS v4.0: 9.0`, Critical): Missing authorization gate and volume bind-mount path validation in dynamic management tools (`0.9.3` to `< 0.43.1`).

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Patched Version |
| :--- | :--- | :--- | :--- |
| Docker MCP Gateway | `CVE-2026-76092` | `0.25.0` to `< 0.43.1` | `0.43.1+` |
| Docker MCP Gateway | `CVE-2026-76099` | `0.9.3` to `< 0.43.1` | `0.43.1+` |

## Usage
```bash
python3 plugins/mcp_gateway/mcp_gateway_cve_2026_76092_audit.py --target http://mcp.internal.corp:8811
python3 plugins/mcp_gateway/mcp_gateway_cve_2026_76092_audit.py --target http://mcp.internal.corp:8811 --version 0.43.0
```
