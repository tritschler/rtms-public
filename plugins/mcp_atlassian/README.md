# Atlassian MCP Server (`mcp-atlassian`) — Multi-CVE Critical Compliance Audit (`CVE-2026-152979` / `CVE-2026-152952`)

## Overview
Passive, strictly read-only version compliance plugin for **Atlassian MCP Server (`sooperset/mcp-atlassian`)** covering **2 critical vulnerabilities** (`CVSS v4.0: 9.3–10.0`):
- `CVE-2026-152979` (`CVSS 10.0`): Authentication bypass in SSE transport middleware (`>= 0.22.0` and `< 0.23.1`; patched in `0.23.1`).
- `CVE-2026-152952` (`CVSS 9.3`): Path injection and SSRF vulnerability (`< 0.24.1`; patched in `0.24.1`).

## Affected & Patched Versions
| Product | CVE | CVSS v4.0 | Affected Versions | Patched Version |
| :--- | :---: | :---: | :--- | :---: |
| `mcp-atlassian` | `CVE-2026-152979` | `10.0` | `>= 0.22.0`, `< 0.23.1` | `0.23.1` |
| `mcp-atlassian` | `CVE-2026-152952` | `9.3` | `< 0.24.1` | `0.24.1` |

## Passive Audit Methodology
This plugin performs strictly read-only compliance verification via:
1. Inventory/SBOM-supplied `--version` strings.
2. Read-only inspection of local Python manifests/lockfiles (`uv.lock`, `poetry.lock`, `requirements.txt`, `pyproject.toml`) via `--path` or local installed Python package metadata on `localhost`.
3. Read-only HTTP/HTTPS `GET` checks against public health/version endpoints (`/healthz`, `/health`, `/version`, `/`).

It never connects to `/sse` or `/messages` and never invokes any MCP tool.

## Usage
```bash
python3 plugins/mcp_atlassian/mcp_atlassian_cve_2026_152979_audit.py --target https://mcp.example.local
python3 plugins/mcp_atlassian/mcp_atlassian_cve_2026_152979_audit.py --target https://mcp.example.local --version 0.23.0
python3 plugins/mcp_atlassian/mcp_atlassian_cve_2026_152979_audit.py --target localhost --path /path/to/project
```
