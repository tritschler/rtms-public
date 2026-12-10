#!/usr/bin/env python3
"""
RTMS Audit Plugin — Fortinet FortiWeb Path Traversal & Auth Bypass Compliance Audit
Target CVE:
  - CVE-2026-142383 (CVSS v3.1: 9.8, Critical): Improper limitation of a pathname to a
    restricted directory (path traversal) in Fortinet FortiWeb allowing an unauthenticated
    remote attacker to bypass authentication and perform administrative requests.

Affected Versions:
  - FortiWeb 7.2.12 (patched in 7.2.13)
  - FortiWeb 7.4.10 through 7.4.12 (patched in 7.4.13)
  - FortiWeb 7.6.5 through 7.6.9 (patched in 7.6.10)
  - FortiWeb 8.0.2 through 8.0.5 (patched in 8.0.6)

Strictly read-only passive version compliance check via FortiWeb management portal
metadata or supplied firmware version string. Does NOT perform path traversal requests,
authentication attempts, or configuration modifications.
"""

import argparse
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


FORTIWEB_CVES: List[str] = ["CVE-2026-142383"]


def parse_fortiweb_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Fortinet FortiWeb firmware version string into (major, minor, patch).
    Examples:
      - '8.0.5' -> (8, 0, 5)
      - 'FortiWeb-VM v7.6.9-build1234' -> (7, 6, 9)
      - 'FortiWeb 7.4.12' -> (7, 4, 12)
      - '"version": "v7.2.12"' -> (7, 2, 12)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"fortiweb(?:-[a-z0-9]+)?[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:fortiweb_?version|firmware_?version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_fortiweb_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate a FortiWeb firmware version tuple against CVE-2026-142383.
    Returns (is_vulnerable, fixed_version, reason).
    """
    major, minor, patch = version
    ver_str = f"{major}.{minor}.{patch}"

    if (major, minor) == (7, 2) and patch == 12:
        fixed = "7.2.13"
        return (
            True,
            fixed,
            f"Fortinet FortiWeb {ver_str} is vulnerable to CVE-2026-142383 "
            f"(path traversal / admin authentication bypass; CVSS v3.1 9.8, fixed in {fixed}).",
        )
    if (major, minor) == (7, 4) and 10 <= patch <= 12:
        fixed = "7.4.13"
        return (
            True,
            fixed,
            f"Fortinet FortiWeb {ver_str} (7.4.10–7.4.12) is vulnerable to CVE-2026-142383 "
            f"(path traversal / admin authentication bypass; CVSS v3.1 9.8, fixed in {fixed}).",
        )
    if (major, minor) == (7, 6) and 5 <= patch <= 9:
        fixed = "7.6.10"
        return (
            True,
            fixed,
            f"Fortinet FortiWeb {ver_str} (7.6.5–7.6.9) is vulnerable to CVE-2026-142383 "
            f"(path traversal / admin authentication bypass; CVSS v3.1 9.8, fixed in {fixed}).",
        )
    if (major, minor) == (8, 0) and 2 <= patch <= 5:
        fixed = "8.0.6"
        return (
            True,
            fixed,
            f"Fortinet FortiWeb {ver_str} (8.0.2–8.0.5) is vulnerable to CVE-2026-142383 "
            f"(path traversal / admin authentication bypass; CVSS v3.1 9.8, fixed in {fixed}).",
        )

    return (
        False,
        "8.0.6",
        f"Fortinet FortiWeb {ver_str} is outside the affected firmware ranges for CVE-2026-142383.",
    )


class FortiWebAuditPlugin(BasePlugin):
    name = "fortiweb_cve_2026_142383_audit"
    description = (
        "Passive firmware version compliance check for Fortinet FortiWeb path traversal "
        "and administrative authentication bypass (CVE-2026-142383, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "fortiweb_cve_2026_142383_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-142383",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8443))
        scheme = "http" if port in (80, 8080) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/login", "/", "/api/v2.0/system/status"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
                },
                method="GET",
            )
            headers_blob = ""
            body = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                if e.headers:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in e.headers.items())
                try:
                    body = e.read(32768).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if "fortiweb" in combined.lower() or path == "/api/v2.0/system/status":
                if "fortiweb" in combined.lower():
                    evidence.append(f"FortiWeb indicators detected on {path}")
                parsed = parse_fortiweb_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"FortiWeb version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("fortiweb_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied fortiweb_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FORTIWEB_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Fortinet FortiWeb firmware version.",
                "remediation": (
                    "Check FortiWeb firmware locally via `get system status` and upgrade to "
                    "7.2.13+, 7.4.13+, 7.6.10+, or 8.0.6+."
                ),
                "evidence": evidence,
            }

        parsed = parse_fortiweb_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FORTIWEB_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized FortiWeb version format: '{raw_version}'.",
                "remediation": "Upgrade FortiWeb firmware to 7.2.13+, 7.4.13+, 7.6.10+, or 8.0.6+.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_fortiweb_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(FORTIWEB_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Fortinet FortiWeb firmware to {fixed} or later immediately and "
                    "restrict HTTP/HTTPS management interfaces to dedicated administration networks."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(FORTIWEB_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Fortinet FortiWeb CVE-2026-142383 Passive Firmware Version Audit"
    )
    parser.add_argument("--target", required=True, help="Target FortiWeb URL or hostname")
    parser.add_argument(
        "--version",
        dest="fortiweb_version",
        help="Override detected FortiWeb firmware version (e.g. 8.0.5)",
    )
    args = parser.parse_args()
    opts = {"fortiweb_version": args.fortiweb_version} if args.fortiweb_version else {}
    print(FortiWebAuditPlugin(args.target, opts).run_audit())
