#!/usr/bin/env python3
"""
RTMS Audit Plugin — Jupyter MCP Server Management Middleware Compliance Audit
Target CVE:
  - CVE-2026-137189 (CVSS 9.3, Critical): Host-header-based access control flaw in
    ManagementRouteSecurityMiddleware of Datalayer Jupyter MCP Server prior to 2.1.3.

Strictly read-only passive version check via public metadata/headers or supplied version string.
Does NOT spoof Host headers or invoke state-changing management routes.
"""

import argparse
import json
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str, options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


def parse_jupyter_mcp_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a Jupyter MCP Server version string (e.g. '2.1.2', 'v2.1.3') into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"(?:jupyter[_\-\s]*mcp[_\-\s]*server|\"version\")[\"'=:\s]+v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_jupyter_mcp_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-137189 (< 2.1.3)."""
    if version < (2, 1, 3):
        return True, "2.1.3"
    return False, "2.1.3"


class JupyterMCPServerAuditPlugin(BasePlugin):
    name = "jupyter_mcp_server_cve_2026_137189_audit"
    description = (
        "Passive version check for Jupyter MCP Server management middleware access control flaw "
        "(CVE-2026-137189, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "jupyter_mcp_server_cve_2026_137189_audit",
            "description": (
                "Passive version check for Jupyter MCP Server management middleware access control flaw "
                "(CVE-2026-137189, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-137189",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 4040))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/health", "/api/healthz"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "application/json, text/plain"},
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
            if "jupyter" in combined.lower() or "mcp" in combined.lower():
                try:
                    data = json.loads(body)
                    if isinstance(data, dict):
                        ver_val = data.get("version") or (
                            data.get("serverInfo", {}).get("version")
                            if isinstance(data.get("serverInfo"), dict)
                            else None
                        )
                        if ver_val:
                            parsed = parse_jupyter_mcp_version(str(ver_val))
                            if parsed:
                                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                                evidence.append(f"Version extracted from JSON at {path}: {ver_str}")
                                return ver_str, evidence
                except json.JSONDecodeError:
                    pass

                parsed = parse_jupyter_mcp_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Version extracted from {path}: {ver_str}")
                    return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("mcp_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied mcp_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-137189"],
                "severity": "INFO",
                "finding": "Could not passively determine Jupyter MCP Server version.",
                "remediation": "Upgrade jupyter-mcp-server to version 2.1.3 or later and restrict network bindings.",
                "evidence": evidence,
            }

        parsed = parse_jupyter_mcp_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-137189"],
                "severity": "INFO",
                "finding": f"Unrecognized Jupyter MCP Server version format: '{raw_version}'.",
                "remediation": "Upgrade jupyter-mcp-server to version 2.1.3 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_jupyter_mcp_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-137189"],
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Jupyter MCP Server {ver_display} is vulnerable to CVE-2026-137189 "
                    f"(< 2.1.3, management route access control flaw)."
                ),
                "remediation": f"Upgrade jupyter-mcp-server to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-137189"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Jupyter MCP Server {ver_display} is at or above patched version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Jupyter MCP Server CVE-2026-137189 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="mcp_version", help="Override detected jupyter-mcp-server version string")
    args = parser.parse_args()
    opts = {"mcp_version": args.mcp_version} if args.mcp_version else {}
    print(JupyterMCPServerAuditPlugin(args.target, opts).run_audit())
