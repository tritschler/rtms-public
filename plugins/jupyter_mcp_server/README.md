# Jupyter MCP Server — CVE-2026-137189 Passive Version Audit

## Overview
Passive compliance plugin verifying whether a **Datalayer Jupyter MCP Server** (`jupyter-mcp-server`) deployment is affected by **CVE-2026-137189** (CVSS 9.3, Critical), an access control validation flaw in `ManagementRouteSecurityMiddleware`.

## Affected & Fixed Versions
| Product | CVE | Affected Versions | Remediation |
| :--- | :--- | :--- | :--- |
| Jupyter MCP Server (`jupyter-mcp-server`) | `CVE-2026-137189` | `< 2.1.3` | `2.1.3+` |

## Usage
```bash
python3 plugins/jupyter_mcp_server/jupyter_mcp_server_cve_2026_137189_audit.py --target http://mcp.example.local:4040 --version 2.1.2
```
