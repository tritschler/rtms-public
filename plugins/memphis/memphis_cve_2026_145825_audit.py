#!/usr/bin/env python3
"""
RTMS Audit Plugin — Memphis Broker Default Root Credential Compliance Audit
Target CVE:
  - CVE-2026-145825 (CVSS v4.0: 9.3, Critical): Memphis through 1.4.4 contains
    a hardcoded default root password fallback when ROOT_PASSWORD is unset.

Affected Versions:
  - Memphis <= 1.4.4 (upgrade to > 1.4.4 / 1.4.5+ and explicitly configure a
    strong ROOT_PASSWORD environment variable)

Strictly read-only passive version compliance check via Memphis HTTP status /
metadata endpoints (default port 9000) or supplied version string.
Does NOT attempt authentication or transmit default credentials.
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


MAX_AFFECTED_VERSION = (1, 4, 4)
RECOMMENDED_FIXED_VERSION = "1.4.5"


def parse_memphis_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Memphis broker semantic version string into (major, minor, patch).
    Examples:
      - '1.4.4' -> (1, 4, 4)
      - 'v1.4.2' -> (1, 4, 2)
      - 'Memphis v1.4.4' -> (1, 4, 4)
      - '{"memphis_version": "1.4.3"}' -> (1, 4, 3)
      - '{"broker_version": "1.4.5"}' -> (1, 4, 5)
    """
    if not text:
        return None

    patterns = [
        r'["\'](?:memphis_version|broker_version|server_version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r"memphis(?:[-_\s]+(?:broker|server|dev))?[\s/:]+v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?",
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_memphis_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-145825:
      - <= 1.4.4 -> vulnerable (requires upgrade beyond 1.4.4, e.g., 1.4.5+)
      - > 1.4.4 -> not affected
    """
    if version <= MAX_AFFECTED_VERSION:
        return True, RECOMMENDED_FIXED_VERSION
    return False, RECOMMENDED_FIXED_VERSION


class MemphisAuditPlugin(BasePlugin):
    name = "memphis_cve_2026_145825_audit"
    description = (
        "Passive version compliance check for Memphis broker hardcoded default root "
        "password vulnerability (CVE-2026-145825, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "memphis_cve_2026_145825_audit",
            "description": (
                "Passive version compliance check for Memphis broker hardcoded default root "
                "password vulnerability (CVE-2026-145825, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145825",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 9000))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/api/status", "/api/version", "/healthz", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json,text/html,*/*",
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
            if "memphis" in combined.lower():
                evidence.append(f"Memphis broker indicators detected on {path}")
                parsed = parse_memphis_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Memphis version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("memphis_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied memphis_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145825"],
                "severity": "INFO",
                "finding": "Could not passively determine Memphis version.",
                "remediation": (
                    "Verify the deployed Memphis version locally (must be > 1.4.4 once patched), "
                    "ensure ROOT_PASSWORD is explicitly set to a strong unique secret, and restrict "
                    "network exposure of the management API port (9000/TCP)."
                ),
                "evidence": evidence,
            }

        parsed = parse_memphis_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145825"],
                "severity": "INFO",
                "finding": f"Unrecognized Memphis version format: '{raw_version}'.",
                "remediation": (
                    "Upgrade Memphis beyond 1.4.4 and explicitly configure a strong ROOT_PASSWORD."
                ),
                "evidence": evidence,
            }

        vuln, fixed = is_memphis_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-145825"],
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Memphis {ver_display} (<= 1.4.4) is vulnerable to CVE-2026-145825 "
                    "(hardcoded default root password fallback when ROOT_PASSWORD is unset)."
                ),
                "remediation": (
                    f"Upgrade Memphis to {fixed} or later when available, explicitly set a strong "
                    "ROOT_PASSWORD environment variable in all deployments, rotate root credentials "
                    "and API tokens, and restrict network access to management port 9000/TCP."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-145825"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Memphis {ver_display} is above the affected <= 1.4.4 range.",
            "remediation": "No action required; ensure ROOT_PASSWORD remains explicitly configured.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Memphis CVE-2026-145825 Passive Audit")
    parser.add_argument("--target", required=True, help="Target Memphis management URL or hostname (default port 9000)")
    parser.add_argument("--version", dest="memphis_version", help="Override detected Memphis version string")
    args = parser.parse_args()
    opts = {"memphis_version": args.memphis_version} if args.memphis_version else {}
    print(MemphisAuditPlugin(args.target, opts).run_audit())
