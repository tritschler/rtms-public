#!/usr/bin/env python3
"""
RTMS Audit Plugin — Froxlor Server Management Panel Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-147650 (CVSS v4.0: 9.4, Critical): Link-following / home directory
    containment bypass in FileDir::makeCorrectDir() affecting Froxlor 2.1.0
    before 2.3.17.
  - CVE-2026-147653 (CVSS v4.0: 9.4, Critical): Argument injection / privilege
    escalation via unvalidated server settings affecting Froxlor 2.0.24 before
    2.3.17.
  - CVE-2026-147652 (CVSS v4.0: 9.2, Critical): PHP code injection in installer
    configuration generation affecting Froxlor 2.2.0 before 2.3.17.

Affected Versions:
  - Froxlor 2.0.24 through < 2.3.17 (CVE-2026-147653)
  - Froxlor 2.1.0 through < 2.3.17 (CVE-2026-147650)
  - Froxlor 2.2.0 through < 2.3.17 (CVE-2026-147652)

Fixed Version:
  - Froxlor 2.3.17+

Strictly read-only passive version compliance check via public Froxlor HTTP(S)
landing/login metadata or supplied version string. Does NOT submit forms,
authenticate, or modify server settings.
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


FROXLOR_CVES: List[str] = [
    "CVE-2026-147650",
    "CVE-2026-147652",
    "CVE-2026-147653",
]
MIN_AFFECTED_147653: Tuple[int, int, int] = (2, 0, 24)
MIN_AFFECTED_147650: Tuple[int, int, int] = (2, 1, 0)
MIN_AFFECTED_147652: Tuple[int, int, int] = (2, 2, 0)
MIN_PATCHED_VERSION: Tuple[int, int, int] = (2, 3, 17)
RECOMMENDED_FIXED_VERSION = "2.3.17"


def parse_froxlor_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Froxlor version string into (major, minor, patch).
    Examples:
      - '2.3.16' -> (2, 3, 16)
      - 'Froxlor 2.2.4' -> (2, 2, 4)
      - 'Froxlor v2.1.0-1' -> (2, 1, 0)
      - 'X-Froxlor-Version: 2.3.17' -> (2, 3, 17)
      - 'froxlor.min.js?v=2.0.24' -> (2, 0, 24)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"x-froxlor-version\s*:\s*v?(\d+)\.(\d+)\.(\d+)",
        r"froxlor(?:\s+(?:server\s+management\s+panel|panel))?[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:froxlor_?version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"froxlor[^\n]{0,60}[?&]v=(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_froxlor_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate a Froxlor version tuple against CVE-2026-147650, CVE-2026-147652,
    and CVE-2026-147653.
    Returns (is_vulnerable, matching_cves, fixed_version, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    matched_cves: List[str] = []

    if version < MIN_PATCHED_VERSION:
        if version >= MIN_AFFECTED_147650:
            matched_cves.append("CVE-2026-147650")
        if version >= MIN_AFFECTED_147652:
            matched_cves.append("CVE-2026-147652")
        if version >= MIN_AFFECTED_147653:
            matched_cves.append("CVE-2026-147653")

    if matched_cves:
        return (
            True,
            matched_cves,
            RECOMMENDED_FIXED_VERSION,
            (
                f"Froxlor {ver_str} (< {RECOMMENDED_FIXED_VERSION}) is affected by "
                f"{', '.join(matched_cves)} (symlink containment bypass / argument injection / "
                f"installer code injection; CVSS v4.0 up to 9.4 Critical)."
            ),
        )

    if version >= MIN_PATCHED_VERSION:
        return (
            False,
            [],
            RECOMMENDED_FIXED_VERSION,
            (
                f"Froxlor {ver_str} meets or exceeds patched release {RECOMMENDED_FIXED_VERSION} "
                f"(compliant for CVE-2026-147650, CVE-2026-147652, and CVE-2026-147653)."
            ),
        )

    return (
        False,
        [],
        RECOMMENDED_FIXED_VERSION,
        (
            f"Froxlor {ver_str} is below the reported 2.0.24–<2.3.17 range for "
            f"CVE-2026-147650/147652/147653; upgrading to {RECOMMENDED_FIXED_VERSION}+ is still recommended."
        ),
    )


class FroxlorAuditPlugin(BasePlugin):
    name = "froxlor_cve_2026_147650_audit"
    description = (
        "Passive version compliance check for Froxlor Server Management Panel "
        "symlink containment, argument injection, and installer code injection flaws "
        "(CVE-2026-147650 / CVE-2026-147652 / CVE-2026-147653, CVSS 9.4)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "froxlor_cve_2026_147650_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-147650, CVE-2026-147652, CVE-2026-147653",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "http" if port in (80, 8080) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/index.php", "/froxlor/", "/froxlor/index.php"):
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
            if "froxlor" in combined.lower():
                evidence.append(f"Froxlor indicators detected on {path}")
                parsed = parse_froxlor_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Froxlor version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("froxlor_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied froxlor_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FROXLOR_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Froxlor version.",
                "remediation": (
                    f"Verify the installed Froxlor version locally (e.g. lib/Froxlor/Froxlor.php or "
                    f"package manager) and upgrade to {RECOMMENDED_FIXED_VERSION} or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_froxlor_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FROXLOR_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Froxlor version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade Froxlor to version {RECOMMENDED_FIXED_VERSION} or later."
                ),
                "evidence": evidence,
            }

        vuln, matched_cves, fixed, reason = is_froxlor_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.4,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Froxlor to version {fixed} or later immediately, ensure the "
                    "installer directory is removed after setup, and restrict administrative "
                    "panel access to trusted management networks."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(FROXLOR_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Froxlor CVE-2026-147650 / CVE-2026-147652 / CVE-2026-147653 Passive Version Audit"
    )
    parser.add_argument("--target", required=True, help="Target Froxlor URL or hostname")
    parser.add_argument(
        "--version",
        dest="froxlor_version",
        help="Override detected Froxlor version (e.g. 2.3.16)",
    )
    args = parser.parse_args()
    opts = {"froxlor_version": args.froxlor_version} if args.froxlor_version else {}
    print(FroxlorAuditPlugin(args.target, opts).run_audit())
