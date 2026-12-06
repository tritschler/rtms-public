#!/usr/bin/env python3
"""
RTMS Audit Plugin — Snipe-IT Stored XSS & Custom CSS Injection Compliance Audit
Target CVEs:
  - CVE-2026-145620 (CVSS v4.0: 9.3, Critical): Snipe-IT before 8.8.0 contains
    a stored cross-site scripting vulnerability due to double-parsed HTML in
    uploaded-file gallery notes.
  - CVE-2026-145627 (CVSS v4.0: 9.3, Critical): Snipe-IT from 8.7.0 before 8.8.0
    contains a CSS injection vulnerability allowing bypass of the Custom CSS
    sanitizer.

Affected Versions:
  - Snipe-IT < 8.7.0: affected by CVE-2026-145620
  - Snipe-IT 8.7.0 to < 8.8.0: affected by CVE-2026-145620 and CVE-2026-145627
  - Fixed in: 8.8.0+

Strictly read-only passive version compliance check via Snipe-IT public HTTP/HTTPS
login/footer metadata or supplied version string.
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


SNIPE_IT_CVES: List[str] = ["CVE-2026-145620", "CVE-2026-145627"]


def parse_snipe_it_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Snipe-IT semantic version string into (major, minor, patch).
    Examples:
      - '8.7.2' -> (8, 7, 2)
      - 'v8.6.5-pre' -> (8, 6, 5)
      - 'Snipe-IT version v8.7.1 - build 15432' -> (8, 7, 1)
      - 'Version v8.8.0 build 16000' -> (8, 8, 0)
    """
    if not text:
        return None

    patterns = [
        r"snipe-?it\s+(?:version\s+)?v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?",
        r"(?:version|release)\s*:?\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?(?:\s*[-–]\s*build\s+\d+)?",
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_snipe_it_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, List[str]]:
    """
    Return (is_vulnerable, fixed_version, matching_cves) for Snipe-IT:
      - < 8.7.0 -> CVE-2026-145620 (fixed in 8.8.0)
      - 8.7.0 <= version < 8.8.0 -> CVE-2026-145620, CVE-2026-145627 (fixed in 8.8.0)
      - >= 8.8.0 -> Not affected
    """
    matched: List[str] = []
    if version < (8, 8, 0):
        matched.append("CVE-2026-145620")
    if (8, 7, 0) <= version < (8, 8, 0):
        matched.append("CVE-2026-145627")
    return (len(matched) > 0, "8.8.0", matched)


class SnipeITAuditPlugin(BasePlugin):
    name = "snipe_it_cve_2026_145620_audit"
    description = (
        "Passive version compliance check for Snipe-IT stored XSS and Custom CSS sanitizer bypass "
        "vulnerabilities (CVE-2026-145620, CVE-2026-145627, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "snipe_it_cve_2026_145620_audit",
            "description": (
                "Passive version compliance check for Snipe-IT stored XSS and Custom CSS sanitizer bypass "
                "vulnerabilities (CVE-2026-145620, CVE-2026-145627, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145620, CVE-2026-145627",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/login", "/", "/api/v1/version"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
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
            if "snipe-it" in lower or "snipeit" in lower:
                evidence.append(f"Snipe-IT indicators detected on {path}")
                parsed = parse_snipe_it_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Snipe-IT version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("snipe_it_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied snipe_it_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SNIPE_IT_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Snipe-IT version.",
                "remediation": "Upgrade Snipe-IT to version 8.8.0 or later.",
                "evidence": evidence,
            }

        parsed = parse_snipe_it_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SNIPE_IT_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Snipe-IT version format: '{raw_version}'.",
                "remediation": "Upgrade Snipe-IT to version 8.8.0 or later.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves = is_snipe_it_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Snipe-IT {ver_display} is vulnerable to {', '.join(matched_cves)} "
                    f"(fixed in {fixed})."
                ),
                "remediation": f"Upgrade Snipe-IT to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SNIPE_IT_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Snipe-IT {ver_display} is at or above patched version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Snipe-IT CVE-2026-145620 / CVE-2026-145627 Passive Audit")
    parser.add_argument("--target", required=True, help="Target Snipe-IT URL or hostname")
    parser.add_argument("--version", dest="snipe_it_version", help="Override detected Snipe-IT version string")
    args = parser.parse_args()
    opts = {"snipe_it_version": args.snipe_it_version} if args.snipe_it_version else {}
    print(SnipeITAuditPlugin(args.target, opts).run_audit())
