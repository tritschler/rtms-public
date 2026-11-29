#!/usr/bin/env python3
"""
RTMS Audit Plugin — D-Link R15 Upload Handler Firmware Compliance Audit
Target CVE:
  - CVE-2026-138165 (CVSS 9.3, Critical): OS command injection in Upload Handler component of
    D-Link R15 firmware up to 1.22.

Strictly read-only passive firmware version check via device status page or supplied firmware string.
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


def parse_dlink_r15_firmware(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a D-Link R15 firmware string (e.g. '1.22', 'v1.22.01', '1.23') into (major, minor, patch)."""
    if not text:
        return None
    m = re.search(r"\bv?(\d+)\.(\d+)(?:(?:\.|B)(\d+))?\b", text.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def is_dlink_r15_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-138165 (<= 1.22)."""
    if (version[0], version[1]) <= (1, 22):
        return True, "1.23"
    return False, "1.23"


class DLinkR15AuditPlugin(BasePlugin):
    name = "dlink_r15_cve_2026_138165_audit"
    description = (
        "Passive firmware version check for D-Link R15 Upload Handler vulnerability "
        "(CVE-2026-138165, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "dlink_r15_cve_2026_138165_audit",
            "description": (
                "Passive firmware version check for D-Link R15 Upload Handler vulnerability "
                "(CVE-2026-138165, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-138165",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 80))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = f"{base_url}/"
        req = urllib.request.Request(url, headers={"User-Agent": "RTMS-Compliance-Audit/1.0"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read(65536).decode("utf-8", errors="ignore")
                if "r15" in body.lower() or "d-link" in body.lower():
                    parsed = parse_dlink_r15_firmware(body)
                    if parsed:
                        ver_str = f"{parsed[0]}.{parsed[1]:02d}"
                        evidence.append(f"Firmware extracted from /: {ver_str}")
                        return ver_str, evidence
        except Exception as e:
            evidence.append(f"HTTP probe {url} failed: {e}")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("firmware_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied firmware_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-138165"],
                "severity": "INFO",
                "finding": "Could not passively determine D-Link R15 firmware version.",
                "remediation": "Upgrade D-Link R15 firmware to 1.23 or later and restrict web management exposure.",
                "evidence": evidence,
            }

        parsed = parse_dlink_r15_firmware(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-138165"],
                "severity": "INFO",
                "finding": f"Unrecognized D-Link R15 firmware version format: '{raw_version}'.",
                "remediation": "Upgrade D-Link R15 firmware to 1.23 or later and restrict web management exposure.",
                "evidence": evidence,
            }

        vuln, fixed = is_dlink_r15_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]:02d}" if parsed[2] == 0 else f"{parsed[0]}.{parsed[1]:02d}.{parsed[2]:02d}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-138165"],
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"D-Link R15 firmware {ver_display} is vulnerable to "
                    f"CVE-2026-138165 (<= 1.22)."
                ),
                "remediation": "Upgrade D-Link R15 firmware to version 1.23 or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-138165"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"D-Link R15 firmware {ver_display} is above affected version 1.22.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="D-Link R15 CVE-2026-138165 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="firmware_version", help="Override detected firmware version string")
    args = parser.parse_args()
    opts = {"firmware_version": args.firmware_version} if args.firmware_version else {}
    print(DLinkR15AuditPlugin(args.target, opts).run_audit())
