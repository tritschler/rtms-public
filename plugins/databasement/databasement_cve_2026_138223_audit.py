#!/usr/bin/env python3
"""
RTMS Audit Plugin — David-Crty Databasement Toast Template Neutralization Compliance Audit
Target CVE:
  - CVE-2026-138223 (CVSS 10.0, Critical): Improper neutralization of special elements used in a
    template engine in Toast Notification Helper of David-Crty Databasement up to 1.7.12 (fixed in 1.7.13).

Strictly read-only passive version check via public page metadata or supplied version string.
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
        def __init__(self, target: str, options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


def parse_databasement_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a Databasement version string (e.g. '1.7.12', 'v1.7.13') into (major, minor, patch)."""
    if not text:
        return None
    m = re.search(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b", text.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def is_databasement_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-138223 (<= 1.7.12, fixed in 1.7.13)."""
    if version <= (1, 7, 12):
        return True, "1.7.13"
    return False, "1.7.13"


class DatabasementAuditPlugin(BasePlugin):
    name = "databasement_cve_2026_138223_audit"
    description = (
        "Passive version check for David-Crty Databasement Toast template engine neutralization vulnerability "
        "(CVE-2026-138223, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "databasement_cve_2026_138223_audit",
            "description": (
                "Passive version check for David-Crty Databasement Toast template engine neutralization vulnerability "
                "(CVE-2026-138223, CVSS 10.0)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-138223",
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
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/login", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(url, headers={"User-Agent": "RTMS-Compliance-Audit/1.0"}, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if "databasement" not in body.lower():
                continue
            parsed = parse_databasement_version(body)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("databasement_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied databasement_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-138223"],
                "severity": "INFO",
                "finding": "Could not passively determine Databasement version.",
                "remediation": "Upgrade Databasement to version 1.7.13 or later.",
                "evidence": evidence,
            }

        parsed = parse_databasement_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-138223"],
                "severity": "INFO",
                "finding": f"Unrecognized Databasement version format: '{raw_version}'.",
                "remediation": "Upgrade Databasement to version 1.7.13 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_databasement_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-138223"],
                "severity": "CRITICAL",
                "cvss": 10.0,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Databasement {ver_display} is vulnerable to CVE-2026-138223 "
                    f"(<= 1.7.12, template engine neutralization flaw fixed in {fixed})."
                ),
                "remediation": f"Upgrade Databasement to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-138223"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Databasement {ver_display} is at or above patched version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Databasement CVE-2026-138223 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="databasement_version", help="Override detected version string")
    args = parser.parse_args()
    opts = {"databasement_version": args.databasement_version} if args.databasement_version else {}
    print(DatabasementAuditPlugin(args.target, opts).run_audit())
