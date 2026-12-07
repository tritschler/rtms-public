#!/usr/bin/env python3
"""
RTMS Audit Plugin — NebulaGraph MetaService Authentication Compliance Audit
Target CVE:
  - CVE-2026-145810 (CVSS v4.0: 9.3, Critical): NebulaGraph through 3.8.0
    contains a missing authentication vulnerability in the metad Thrift
    MetaService affecting user and role management RPCs.

Affected Versions:
  - NebulaGraph <= 3.8.0 (upgrade to > 3.8.0 / 3.8.1+ and restrict network
    access to the metad Thrift port 9559/TCP)

Strictly read-only passive version compliance check via NebulaGraph HTTP status
and metrics endpoints (default metad HTTP port 19559) or supplied version string.
Does NOT invoke Thrift MetaService RPCs.
"""

import argparse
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


MAX_AFFECTED_VERSION = (3, 8, 0)
RECOMMENDED_FIXED_VERSION = "3.8.1"


def parse_nebulagraph_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a NebulaGraph semantic version string into (major, minor, patch).
    Examples:
      - '3.8.0' -> (3, 8, 0)
      - 'v3.6.0' -> (3, 6, 0)
      - 'NebulaGraph 3.8.0' -> (3, 8, 0)
      - 'nebula-metad version 3.8.0' -> (3, 8, 0)
      - 'nebula_build_info{version="3.8.0"}' -> (3, 8, 0)
      - '{"version": "3.8.1"}' -> (3, 8, 1)
    """
    if not text:
        return None

    patterns = [
        r"nebula(?:graph|[-_](?:metad|graphd|storaged))?(?:\s+version)?[\s/:]+v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?",
        r'nebula_build_info\{[^}]*version=["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r'["\'](?:nebula_version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_nebulagraph_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-145810:
      - <= 3.8.0 -> vulnerable (requires upgrade beyond 3.8.0, e.g., 3.8.1+)
      - > 3.8.0 -> not affected
    """
    if version <= MAX_AFFECTED_VERSION:
        return True, RECOMMENDED_FIXED_VERSION
    return False, RECOMMENDED_FIXED_VERSION


class NebulaGraphAuditPlugin(BasePlugin):
    name = "nebulagraph_cve_2026_145810_audit"
    description = (
        "Passive version compliance check for NebulaGraph metad Thrift MetaService "
        "missing authentication vulnerability (CVE-2026-145810, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "nebulagraph_cve_2026_145810_audit",
            "description": (
                "Passive version compliance check for NebulaGraph metad Thrift MetaService "
                "missing authentication vulnerability (CVE-2026-145810, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145810",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 19559))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/status", "/metrics", "/flags", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json,text/plain,*/*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            lower = combined.lower()
            if any(ind in lower for ind in ("nebula", "git_info_sha", "metad", "graphd")):
                evidence.append(f"NebulaGraph service indicators detected on {path}")
                parsed = parse_nebulagraph_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"NebulaGraph version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("nebulagraph_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied nebulagraph_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145810"],
                "severity": "INFO",
                "finding": "Could not passively determine NebulaGraph version.",
                "remediation": (
                    "Verify the installed NebulaGraph version locally (must be > 3.8.0 once patched) "
                    "and restrict network access to the metad Thrift port (9559/TCP) to trusted cluster nodes only."
                ),
                "evidence": evidence,
            }

        parsed = parse_nebulagraph_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145810"],
                "severity": "INFO",
                "finding": f"Unrecognized NebulaGraph version format: '{raw_version}'.",
                "remediation": (
                    "Upgrade NebulaGraph beyond 3.8.0 and isolate the metad Thrift port (9559/TCP) "
                    "on an internal cluster network."
                ),
                "evidence": evidence,
            }

        vuln, fixed = is_nebulagraph_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-145810"],
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"NebulaGraph {ver_display} (<= 3.8.0) is vulnerable to CVE-2026-145810 "
                    "(missing authentication in metad Thrift MetaService)."
                ),
                "remediation": (
                    f"Upgrade NebulaGraph to {fixed} or later when available, restrict network access "
                    "to the metad Thrift port (9559/TCP) via firewall/network policies, and enforce "
                    "mTLS/cluster segmentation for internal RPC services."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-145810"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"NebulaGraph {ver_display} is above the affected <= 3.8.0 range.",
            "remediation": "No action required; continue enforcing network isolation for internal metad ports.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NebulaGraph CVE-2026-145810 Passive Audit")
    parser.add_argument("--target", required=True, help="Target NebulaGraph HTTP status URL or hostname (default port 19559)")
    parser.add_argument("--version", dest="nebulagraph_version", help="Override detected NebulaGraph version string")
    args = parser.parse_args()
    opts = {"nebulagraph_version": args.nebulagraph_version} if args.nebulagraph_version else {}
    print(NebulaGraphAuditPlugin(args.target, opts).run_audit())
