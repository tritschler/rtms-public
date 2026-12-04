#!/usr/bin/env python3
"""
RTMS Audit Plugin — Zimbra Collaboration Suite (ZCS) Multi-CVE Compliance Audit
Target CVEs (6 Critical CVEs, CVSS v3.1: 9.3–9.8):
  - CVE-2026-93646  (CVSS 9.8): OnlyOffice integration JWT authorization flaw
    (ZCS 10.1.16 through 10.1.20; public DocBuilder route blocked in 10.1.21).
  - CVE-2026-93648  (CVSS 9.3): Classic Web Client stored XSS via iCalendar organizer address
    (ZCS 10.1.0 through 10.1.21).
  - CVE-2026-137834 (CVSS 9.3): Classic Web Client stored XSS via iCalendar RESOURCE attendee
    (ZCS 10.1.0 through 10.1.21).
  - CVE-2026-137835 (CVSS 9.3): Attach Mail Zimlet stored XSS via From display name
    (ZCS 10.1.0 through 10.1.21).
  - CVE-2026-137836 (CVSS 9.3): XML sanitizer stored XSS via character references in text nodes
    (ZCS 10.1.0 through 10.1.21).
  - CVE-2026-137837 (CVSS 9.3): XML sanitizer stored XSS via xml-stylesheet processing instructions
    (ZCS 10.1.0 through 10.1.21).

Strictly read-only passive version compliance check via public HTTP metadata
or supplied Zimbra ZCS version string.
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


ZIMBRA_CVES: List[str] = [
    "CVE-2026-93646",
    "CVE-2026-93648",
    "CVE-2026-137834",
    "CVE-2026-137835",
    "CVE-2026-137836",
    "CVE-2026-137837",
]

ZIMBRA_XSS_CVES: List[str] = [
    "CVE-2026-93648",
    "CVE-2026-137834",
    "CVE-2026-137835",
    "CVE-2026-137836",
    "CVE-2026-137837",
]


def parse_zimbra_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Zimbra Collaboration Suite (ZCS) version string into (major, minor, patch).
    Examples:
      - '10.1.20' -> (10, 1, 20)
      - 'Zimbra 10.1.21_GA_4715' -> (10, 1, 21)
      - 'Release 10.1.16.GA.4650.UBUNTU22_64' -> (10, 1, 16)
      - 'ZCS 10.1.22' -> (10, 1, 22)
    """
    if not text:
        return None

    patterns = [
        r"\b(?:Zimbra|ZCS)[\s/:_-]+(?:Release[\s]+)?v?(\d+)\.(\d+)\.(\d+)(?:[._\-]?(?:GA|NETWORK|FOSS|p\d+))?",
        r"\bRelease\s+(\d+)\.(\d+)\.(\d+)[._]GA\b",
        r"\b(\d+)\.(\d+)\.(\d+)_GA_\d+\b",
        r'["\'](?:zimbra_?version|zcs_?version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)[^"\']*["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[._\-][A-Za-z0-9._\-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_zimbra_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate a ZCS version against the 6 critical CVEs:
      - 10.1.16 <= v <= 10.1.20: All 6 CVEs (CVE-2026-93646 CVSS 9.8 + 5 stored XSS CVSS 9.3)
      - 10.1.0 <= v <= 10.1.15 or v == 10.1.21: 5 stored XSS CVEs (CVSS 9.3)
      - >= 10.1.22 or outside 10.1.0-10.1.21: Compliant against this advisory batch.
    Returns (is_vulnerable, fixed_version, matching_cves, max_cvss).
    """
    if (10, 1, 16) <= version <= (10, 1, 20):
        return True, "10.1.22", list(ZIMBRA_CVES), 9.8

    if (10, 1, 0) <= version <= (10, 1, 21):
        return True, "10.1.22", list(ZIMBRA_XSS_CVES), 9.3

    return False, "10.1.22", [], 0.0


class ZimbraAuditPlugin(BasePlugin):
    name = "zimbra_cve_2026_93646_audit"
    description = (
        "Passive version compliance check for Zimbra Collaboration Suite (ZCS) OnlyOffice JWT "
        "authorization and Classic Web Client / XML sanitizer stored XSS (6 CVEs, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "zimbra_cve_2026_93646_audit",
            "description": (
                "Passive version compliance check for Zimbra Collaboration Suite (ZCS) OnlyOffice JWT "
                "authorization and Classic Web Client / XML sanitizer stored XSS (6 CVEs, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": (
                "CVE-2026-93646, CVE-2026-93648, CVE-2026-137834, "
                "CVE-2026-137835, CVE-2026-137836, CVE-2026-137837"
            ),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443, 7071) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/zimbra/", "/js/zimbraMail/share/model/ZmSettings.js"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/javascript,*/*",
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
            if "zimbra" in combined.lower() or "zmsettings" in combined.lower():
                parsed = parse_zimbra_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Zimbra ZCS version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Zimbra indicators observed on {path} (exact patch version not disclosed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("zimbra_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied zimbra_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ZIMBRA_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Zimbra Collaboration Suite (ZCS) version.",
                "remediation": (
                    "Check installed ZCS release (`zmcontrol -v`) and apply the latest Zimbra "
                    "10.1.x security patch (>= 10.1.22)."
                ),
                "evidence": evidence,
            }

        parsed = parse_zimbra_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ZIMBRA_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Zimbra ZCS version format: '{raw_version}'.",
                "remediation": "Verify ZCS release via `zmcontrol -v` and upgrade to 10.1.22 or later.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves, max_cvss = is_zimbra_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Zimbra Collaboration Suite {ver_display} is affected by {len(matched_cves)} "
                    f"critical CVE(s): {', '.join(matched_cves)}."
                ),
                "remediation": (
                    f"Upgrade Zimbra Collaboration Suite to version {fixed} or later immediately "
                    "and review OnlyOffice integration access controls."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ZIMBRA_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Zimbra Collaboration Suite {ver_display} is outside the affected 10.1.0–10.1.21 range.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zimbra Collaboration Suite (ZCS) 6-CVE Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="zimbra_version", help="Override detected ZCS version string")
    args = parser.parse_args()
    opts = {"zimbra_version": args.zimbra_version} if args.zimbra_version else {}
    print(ZimbraAuditPlugin(args.target, opts).run_audit())
