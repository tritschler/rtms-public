#!/usr/bin/env python3
"""
RTMS Audit Plugin — Docker MCP Gateway Auth Middleware & Dynamic Tool Authorization Audit
Target CVEs:
  - CVE-2026-76092 (CVSS v4.0: 9.2, Critical): From version 0.25.0 to before 0.43.1,
    when Docker MCP Gateway runs in container mode, the bearer-token authentication
    middleware is not installed on HTTP MCP endpoints.
  - CVE-2026-76099 (CVSS v4.0: 9.0, Critical): From version 0.9.3 to before 0.43.1,
    dynamic management tools lack authorization gates and host-path allowlist
    validation on volume templates.

Affected Versions:
  - Docker MCP Gateway 0.9.3 to < 0.43.1 (Fixed in 0.43.1+)

Strictly read-only passive version check via public health/version metadata endpoints
or supplied version string. Never invokes management tools or mutating routes.
"""

import argparse
import json
import re
import ssl
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


MCP_GATEWAY_CVES: List[str] = ["CVE-2026-76092", "CVE-2026-76099"]


def parse_mcp_gateway_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Docker MCP Gateway version string into (major, minor, patch).
    Examples:
      - '0.43.0' -> (0, 43, 0)
      - 'v0.43.1' -> (0, 43, 1)
      - '{"serverInfo": {"name": "mcp-gateway", "version": "0.25.0"}}' -> (0, 25, 0)
    """
    if not text:
        return None

    patterns = [
        r'(?:mcp[_\-\s]*gateway|"version")["\'=:\s]+v?(\d+)\.(\d+)\.(\d+)\b',
        r'^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_mcp_gateway_version_vulnerable(
    version: Tuple[int, int, int]
) -> Tuple[bool, str, List[str]]:
    """
    Return (is_vulnerable, fixed_version, matching_cves):
      - 0.25.0 <= version < 0.43.1: CVE-2026-76092 (CVSS 9.2) & CVE-2026-76099 (CVSS 9.0)
      - 0.9.3 <= version < 0.25.0: CVE-2026-76099 (CVSS 9.0)
      - < 0.9.3 or >= 0.43.1: Not affected / Patched in 0.43.1
    """
    if (0, 25, 0) <= version < (0, 43, 1):
        return True, "0.43.1", ["CVE-2026-76092", "CVE-2026-76099"]
    if (0, 9, 3) <= version < (0, 25, 0):
        return True, "0.43.1", ["CVE-2026-76099"]
    return False, "0.43.1", []


class MCPGatewayAuditPlugin(BasePlugin):
    name = "mcp_gateway_cve_2026_76092_audit"
    description = (
        "Passive version compliance check for Docker MCP Gateway authentication middleware "
        "and dynamic tool authorization flaws (CVE-2026-76092 / CVE-2026-76099, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "mcp_gateway_cve_2026_76092_audit",
            "description": (
                "Passive version compliance check for Docker MCP Gateway authentication middleware "
                "and dynamic tool authorization flaws (CVE-2026-76092 / CVE-2026-76099, CVSS 9.2)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-76092, CVE-2026-76099",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8811))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/health", "/healthz", "/version", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/plain, */*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(32768).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if "mcp" in combined.lower() or "gateway" in combined.lower():
                try:
                    data = json.loads(body)
                    if isinstance(data, dict):
                        ver_val = data.get("version") or (
                            data.get("serverInfo", {}).get("version")
                            if isinstance(data.get("serverInfo"), dict)
                            else None
                        )
                        if ver_val:
                            parsed = parse_mcp_gateway_version(str(ver_val))
                            if parsed:
                                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                                evidence.append(f"MCP Gateway version extracted from JSON at {path}: {ver_str}")
                                return ver_str, evidence
                except json.JSONDecodeError:
                    pass

                parsed = parse_mcp_gateway_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"MCP Gateway version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("gateway_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied gateway_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MCP_GATEWAY_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Docker MCP Gateway version.",
                "remediation": "Upgrade Docker MCP Gateway to version 0.43.1 or later and restrict HTTP listener bindings.",
                "evidence": evidence,
            }

        parsed = parse_mcp_gateway_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MCP_GATEWAY_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Docker MCP Gateway version format: '{raw_version}'.",
                "remediation": "Upgrade Docker MCP Gateway to version 0.43.1 or later.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves = is_mcp_gateway_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            max_cvss = 9.2 if "CVE-2026-76092" in matched_cves else 9.0
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Docker MCP Gateway {ver_display} is vulnerable to {', '.join(matched_cves)} "
                    f"(patched in {fixed})."
                ),
                "remediation": f"Upgrade Docker MCP Gateway to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MCP_GATEWAY_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Docker MCP Gateway {ver_display} is not within the affected version range (patched in {fixed}+).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Docker MCP Gateway CVE-2026-76092 / CVE-2026-76099 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="gateway_version", help="Override detected MCP Gateway version string")
    args = parser.parse_args()
    opts = {"gateway_version": args.gateway_version} if args.gateway_version else {}
    print(MCPGatewayAuditPlugin(args.target, opts).run_audit())
