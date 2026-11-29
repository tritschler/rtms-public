#!/usr/bin/env python3
"""
RTMS Audit Plugin — Tenda AC10U Firmware Compliance Audit
Target CVEs:
  - CVE-2026-138091 (CVSS 9.3, Critical): Missing authentication in Web UI Telnet service handler of
    Tenda AC10U firmware 15.03.06.48.
  - CVE-2026-138090 (CVSS 9.3, Critical): OS command injection in ATE Service component of
    Tenda AC10U firmware 15.03.06.48.
  - CVE-2026-138082 (CVSS 9.3, Critical): OS command injection in ATE Service component of
    Tenda AC10U firmware 15.03.06.48_multi_TDE01.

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


TENDA_AC10U_CVES: List[str] = ["CVE-2026-138091", "CVE-2026-138090", "CVE-2026-138082"]


def parse_tenda_ac10u_firmware(text: str) -> Optional[Tuple[int, int, int, int]]:
    """Parse a Tenda AC10U firmware string (e.g. '15.03.06.48', 'V15.03.06.48_multi_TDE01') into 4-tuple."""
    if not text:
        return None
    m = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\.(\d+)(?:_[A-Za-z0-9_]+)?\b", text.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))


def is_tenda_ac10u_vulnerable(version: Tuple[int, int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-138091 / 138090 / 138082 (<= 15.03.06.48)."""
    if version <= (15, 3, 6, 48):
        return True, "15.03.06.49"
    return False, "15.03.06.49"


class TendaAC10UAuditPlugin(BasePlugin):
    name = "tenda_ac10u_cve_2026_138091_audit"
    description = (
        "Passive firmware version check for Tenda AC10U Web UI & ATE Service vulnerabilities "
        "(CVE-2026-138091, CVE-2026-138090, CVE-2026-138082, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "tenda_ac10u_cve_2026_138091_audit",
            "description": (
                "Passive firmware version check for Tenda AC10U Web UI & ATE Service vulnerabilities "
                "(CVE-2026-138091, CVE-2026-138090, CVE-2026-138082, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-138091, CVE-2026-138090, CVE-2026-138082",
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
                if "ac10u" in body.lower() or "tenda" in body.lower():
                    parsed = parse_tenda_ac10u_firmware(body)
                    if parsed:
                        ver_str = f"{parsed[0]}.{parsed[1]:02d}.{parsed[2]:02d}.{parsed[3]:02d}"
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
                "cve": list(TENDA_AC10U_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Tenda AC10U firmware version.",
                "remediation": "Upgrade Tenda AC10U firmware beyond 15.03.06.48 or restrict management interface access.",
                "evidence": evidence,
            }

        parsed = parse_tenda_ac10u_firmware(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TENDA_AC10U_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Tenda AC10U firmware version format: '{raw_version}'.",
                "remediation": "Upgrade Tenda AC10U firmware beyond 15.03.06.48 or restrict management interface access.",
                "evidence": evidence,
            }

        vuln, fixed = is_tenda_ac10u_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]:02d}.{parsed[2]:02d}.{parsed[3]:02d}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(TENDA_AC10U_CVES),
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Tenda AC10U firmware {ver_display} is vulnerable to "
                    f"CVE-2026-138091, CVE-2026-138090, and CVE-2026-138082 (<= 15.03.06.48)."
                ),
                "remediation": "Upgrade Tenda AC10U firmware to 15.03.06.49+ and disable remote management immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(TENDA_AC10U_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Tenda AC10U firmware {ver_display} is above affected build 15.03.06.48.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Tenda AC10U CVE-2026-138091 / 138090 / 138082 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="firmware_version", help="Override detected firmware version string")
    args = parser.parse_args()
    opts = {"firmware_version": args.firmware_version} if args.firmware_version else {}
    print(TendaAC10UAuditPlugin(args.target, opts).run_audit())
