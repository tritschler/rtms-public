#!/usr/bin/env python3
"""
RTMS Audit Plugin — ARTEX Authentication, First-Run Setup & IP Pinning Compliance Audit
Target CVEs:
  - CVE-2026-145659 (CVSS v4.0: 9.3, Critical): ARTEX 0.6.0 before 0.7.0 contains
    an IP pinning bypass vulnerability letting proxy-routed requests skip the
    target gate's approved-address check.
  - CVE-2026-140365 (CVSS v4.0: 9.2, Critical): ARTEX 0.4.0 before 0.5.1 lacks
    rate limiting, lockout, or backoff on authentication and permits weak
    8-character admin passwords.
  - CVE-2026-140422 (CVSS v4.0: 9.2, Critical): ARTEX 0.4.0 before 0.5.0
    contains an authentication bypass in uninitialized first-run setup handling.

Affected Versions:
  - ARTEX 0.4.0 to < 0.5.0: affected by CVE-2026-140365 and CVE-2026-140422 (fixed in 0.5.1)
  - ARTEX 0.5.0 to < 0.5.1: affected by CVE-2026-140365 (fixed in 0.5.1)
  - ARTEX 0.6.0 to < 0.7.0: affected by CVE-2026-145659 (fixed in 0.7.0)
  - Latest patched baseline: 0.7.0+

Strictly read-only passive version compliance check via public ARTEX health/version
endpoints (default port 8787) or supplied version string.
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


ARTEX_CVES: List[str] = ["CVE-2026-140365", "CVE-2026-140422", "CVE-2026-145659"]


def parse_artex_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an ARTEX semantic version string into (major, minor, patch).
    Examples:
      - '0.4.0' -> (0, 4, 0)
      - 'ARTEX v0.5.0' -> (0, 5, 0)
      - '{"app": "artex", "version": "0.5.1"}' -> (0, 5, 1)
    """
    if not text:
        return None

    patterns = [
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?["\']',
        r'\bartex[/\s:]+v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\b',
        r'^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_artex_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, List[str]]:
    """
    Return (is_vulnerable, fixed_version, matching_cves) for ARTEX:
      - 0.4.0 <= version < 0.5.0 -> CVE-2026-140365, CVE-2026-140422 (fixed in 0.5.1)
      - 0.5.0 <= version < 0.5.1 -> CVE-2026-140365 (fixed in 0.5.1)
      - 0.6.0 <= version < 0.7.0 -> CVE-2026-145659 (fixed in 0.7.0)
      - Otherwise (< 0.4.0, 0.5.1–0.5.x, >= 0.7.0) -> Not affected
    """
    matched: List[str] = []
    if (0, 4, 0) <= version < (0, 5, 1):
        matched.append("CVE-2026-140365")
    if (0, 4, 0) <= version < (0, 5, 0):
        matched.append("CVE-2026-140422")
    if (0, 6, 0) <= version < (0, 7, 0):
        matched.append("CVE-2026-145659")

    if "CVE-2026-145659" in matched:
        return (True, "0.7.0", matched)
    if matched:
        return (True, "0.5.1", matched)
    return (False, "0.7.0", matched)


class ArtexAuditPlugin(BasePlugin):
    name = "artex_cve_2026_140365_audit"
    description = (
        "Passive version compliance check for ARTEX authentication rate-limiting, first-run "
        "setup bypass, and proxy IP pinning bypass flaws (CVE-2026-140365, CVE-2026-140422, "
        "CVE-2026-145659, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.1.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "artex_cve_2026_140365_audit",
            "description": (
                "Passive version compliance check for ARTEX authentication rate-limiting, first-run "
                "setup bypass, and proxy IP pinning bypass flaws (CVE-2026-140365, CVE-2026-140422, "
                "CVE-2026-145659, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-140365, CVE-2026-140422, CVE-2026-145659",
            "version": "1.1.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8787))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/api/health", "/health", "/api/version", "/version", "/"):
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
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if "artex" in combined.lower():
                evidence.append(f"ARTEX service indicators detected on {path}")
                parsed = parse_artex_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"ARTEX version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("artex_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied artex_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ARTEX_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine ARTEX version.",
                "remediation": "Upgrade ARTEX to version 0.7.0 or later and restrict access to port 8787.",
                "evidence": evidence,
            }

        parsed = parse_artex_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ARTEX_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized ARTEX version format: '{raw_version}'.",
                "remediation": "Upgrade ARTEX to version 0.7.0 or later.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves = is_artex_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            cvss_score = 9.3 if "CVE-2026-145659" in matched_cves else 9.2
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": cvss_score,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"ARTEX {ver_display} is vulnerable to {', '.join(matched_cves)} "
                    f"(fixed in {fixed})."
                ),
                "remediation": (
                    f"Upgrade ARTEX to version {fixed} or later (latest patched baseline 0.7.0+) "
                    f"immediately and restrict network exposure of the administration port."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ARTEX_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": (
                f"ARTEX {ver_display} is not within the affected 0.4.0–<0.5.1 or 0.6.0–<0.7.0 version ranges."
            ),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ARTEX CVE-2026-140365 / CVE-2026-140422 / CVE-2026-145659 Passive Audit"
    )
    parser.add_argument("--target", required=True, help="Target ARTEX URL or hostname (default port 8787)")
    parser.add_argument("--version", dest="artex_version", help="Override detected ARTEX version string")
    args = parser.parse_args()
    opts = {"artex_version": args.artex_version} if args.artex_version else {}
    print(ArtexAuditPlugin(args.target, opts).run_audit())
