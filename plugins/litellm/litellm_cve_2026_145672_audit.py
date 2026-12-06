#!/usr/bin/env python3
"""
RTMS Audit Plugin — BerriAI LiteLLM Proxy File Read Compliance Audit
Target CVE:
  - CVE-2026-145672 (CVSS v4.0: 10.0, Critical): BerriAI LiteLLM before 1.103.10,
    1.104.x before 1.104.8, 1.105.x before 1.105.6, and 1.106.x before 1.106.5
    contains an unauthenticated file read vulnerability on Enterprise-licensed
    proxies via callback path parameter handling.

Affected Versions:
  - LiteLLM < 1.103.10 (fixed in 1.103.10)
  - LiteLLM 1.104.0 to < 1.104.8 (fixed in 1.104.8)
  - LiteLLM 1.105.0 to < 1.105.6 (fixed in 1.105.6)
  - LiteLLM 1.106.0 to < 1.106.5 (fixed in 1.106.5)

Strictly read-only passive version compliance check via public LiteLLM proxy
health/OpenAPI metadata endpoints (default port 4000) or supplied version string.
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


def parse_litellm_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a BerriAI LiteLLM version string into (major, minor, patch).
    Examples:
      - '1.106.4' -> (1, 106, 4)
      - 'v1.103.9-stable' -> (1, 103, 9)
      - 'x-litellm-version: 1.105.5' -> (1, 105, 5)
      - '{"litellm_version": "1.104.7"}' -> (1, 104, 7)
      - '{"info": {"title": "LiteLLM API", "version": "1.106.5"}}' -> (1, 106, 5)
    """
    if not text:
        return None

    patterns = [
        r"x-litellm-version\s*:\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?",
        r'["\']litellm_version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r'\blitellm[/\s:]+v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\b',
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_litellm_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-145672:
      - < 1.103.10 -> vulnerable (fixed in 1.103.10)
      - 1.104.0 <= version < 1.104.8 -> vulnerable (fixed in 1.104.8)
      - 1.105.0 <= version < 1.105.6 -> vulnerable (fixed in 1.105.6)
      - 1.106.0 <= version < 1.106.5 -> vulnerable (fixed in 1.106.5)
      - 1.103.10+, 1.104.8+, 1.105.6+, 1.106.5+, >= 1.107.0 -> not affected
    """
    major, minor, _patch = version
    if version < (1, 103, 10):
        return True, "1.103.10"
    if (major, minor) == (1, 103):
        return False, "1.103.10"
    if (major, minor) == (1, 104):
        return (version < (1, 104, 8)), "1.104.8"
    if (major, minor) == (1, 105):
        return (version < (1, 105, 6)), "1.105.6"
    if (major, minor) == (1, 106):
        return (version < (1, 106, 5)), "1.106.5"
    return False, "1.106.5"


class LiteLLMAuditPlugin(BasePlugin):
    name = "litellm_cve_2026_145672_audit"
    description = (
        "Passive version compliance check for BerriAI LiteLLM Enterprise proxy unauthenticated "
        "file read vulnerability (CVE-2026-145672, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "litellm_cve_2026_145672_audit",
            "description": (
                "Passive version compliance check for BerriAI LiteLLM Enterprise proxy unauthenticated "
                "file read vulnerability (CVE-2026-145672, CVSS 10.0)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145672",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 4000))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/health/liveliness", "/health/readiness", "/openapi.json", "/health", "/"):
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
            if "litellm" in combined.lower():
                evidence.append(f"LiteLLM proxy indicators detected on {path}")
                parsed = parse_litellm_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"LiteLLM version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("litellm_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied litellm_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145672"],
                "severity": "INFO",
                "finding": "Could not passively determine BerriAI LiteLLM version.",
                "remediation": (
                    "Upgrade BerriAI LiteLLM to 1.103.10+, 1.104.8+, 1.105.6+, or 1.106.5+ "
                    "and restrict network exposure of the proxy port."
                ),
                "evidence": evidence,
            }

        parsed = parse_litellm_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145672"],
                "severity": "INFO",
                "finding": f"Unrecognized BerriAI LiteLLM version format: '{raw_version}'.",
                "remediation": "Upgrade BerriAI LiteLLM to 1.103.10+, 1.104.8+, 1.105.6+, or 1.106.5+.",
                "evidence": evidence,
            }

        vuln, fixed = is_litellm_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-145672"],
                "severity": "CRITICAL",
                "cvss": 10.0,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"BerriAI LiteLLM {ver_display} is vulnerable to CVE-2026-145672 "
                    f"(unauthenticated file read on Enterprise-licensed proxies; fixed in {fixed})."
                ),
                "remediation": (
                    f"Upgrade BerriAI LiteLLM to version {fixed} or later immediately "
                    f"(or 1.106.5+ on the latest branch) and rotate proxy master/provider keys if exposed."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-145672"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"BerriAI LiteLLM {ver_display} is at or above patched baseline {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="BerriAI LiteLLM CVE-2026-145672 Passive Audit")
    parser.add_argument("--target", required=True, help="Target LiteLLM Proxy URL or hostname (default port 4000)")
    parser.add_argument("--version", dest="litellm_version", help="Override detected LiteLLM version string")
    args = parser.parse_args()
    opts = {"litellm_version": args.litellm_version} if args.litellm_version else {}
    print(LiteLLMAuditPlugin(args.target, opts).run_audit())
