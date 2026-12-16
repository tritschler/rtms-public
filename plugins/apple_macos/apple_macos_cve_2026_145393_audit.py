#!/usr/bin/env python3
"""
RTMS Audit Plugin — Apple macOS Critical Multi-CVE Compliance Audit
Target CVEs (December 2026 Apple Security Advisories — 2 Critical CVEs, CVSS v3.1: 9.8):
  - CVE-2026-145393 (CVSS v3.1: 9.8, Critical): Input validation flaw addressed with
    improved input sanitization.
      * Fixed in: macOS Sequoia 15.8.4, macOS Tahoe 26.7.4, macOS Golden Gate 27.3.
  - CVE-2026-132473 (CVSS v3.1: 9.8, Critical): Path handling flaw addressed with
    improved validation.
      * Fixed in: macOS Golden Gate 27.3.

Strictly read-only passive compliance check via MDM/inventory version string
(`--version`) or read-only inspection of `/System/Library/CoreServices/SystemVersion.plist`
on local macOS hosts (`localhost` / `127.0.0.1`). Never invokes shell commands or modifies files.
"""

import argparse
import os
import plistlib
import re
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


MACOS_CVES: List[str] = ["CVE-2026-145393", "CVE-2026-132473"]

FIXED_SEQUOIA: Tuple[int, int, int] = (15, 8, 4)
FIXED_TAHOE: Tuple[int, int, int] = (26, 7, 4)
FIXED_GOLDEN_GATE: Tuple[int, int, int] = (27, 3, 0)
PATCHED_SUMMARY = "macOS Sequoia 15.8.4 / macOS Tahoe 26.7.4 / macOS Golden Gate 27.3"


def parse_macos_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Apple macOS version string into (major, minor, patch).
    Examples:
      - '15.8.3' -> (15, 8, 3)
      - '26.7.4' -> (26, 7, 4)
      - '27.3' -> (27, 3, 0)
      - 'macOS Sequoia 15.8.4' -> (15, 8, 4)
      - 'macOS Golden Gate 27.2.1' -> (27, 2, 1)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"(?:macOS|OS\s*X)(?:\s+(?:Sequoia|Tahoe|Golden\s+Gate|Sonoma|Ventura))?[^0-9\r\n]{0,20}v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?\b",
        r"(?:ProductVersion|version)[\"'=:\s]+v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?\b",
        r"^\s*v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?(?:[\s(][^\r\n]*)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def format_macos_version(version: Tuple[int, int, int]) -> str:
    if version[2] == 0 and version[0] >= 27:
        return f"{version[0]}.{version[1]}"
    return f"{version[0]}.{version[1]}.{version[2]}"


def evaluate_macos_version(
    version: Tuple[int, int, int]
) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate a parsed macOS version tuple against CVE-2026-145393 and CVE-2026-132473.
    Returns (is_vulnerable, matched_cves, fixed_version, reason).
    """
    major = version[0]
    ver_str = format_macos_version(version)

    if major == 27:
        if version < FIXED_GOLDEN_GATE:
            return (
                True,
                ["CVE-2026-145393", "CVE-2026-132473"],
                "27.3",
                (
                    f"macOS Golden Gate {ver_str} is below patched release 27.3 "
                    "(affected by CVE-2026-145393 and CVE-2026-132473, CVSS v3.1: 9.8)."
                ),
            )
        return (
            False,
            [],
            "27.3",
            f"macOS Golden Gate {ver_str} is at or above patched release 27.3.",
        )

    if major == 26:
        if version < FIXED_TAHOE:
            return (
                True,
                ["CVE-2026-145393"],
                "26.7.4",
                (
                    f"macOS Tahoe {ver_str} is below patched release 26.7.4 "
                    "(affected by CVE-2026-145393, CVSS v3.1: 9.8)."
                ),
            )
        return (
            False,
            [],
            "26.7.4",
            f"macOS Tahoe {ver_str} is at or above patched release 26.7.4.",
        )

    if major == 15:
        if version < FIXED_SEQUOIA:
            return (
                True,
                ["CVE-2026-145393"],
                "15.8.4",
                (
                    f"macOS Sequoia {ver_str} is below patched release 15.8.4 "
                    "(affected by CVE-2026-145393, CVSS v3.1: 9.8)."
                ),
            )
        return (
            False,
            [],
            "15.8.4",
            f"macOS Sequoia {ver_str} is at or above patched release 15.8.4.",
        )

    if major < 15:
        return (
            True,
            ["CVE-2026-145393"],
            PATCHED_SUMMARY,
            (
                f"macOS {ver_str} is an older branch below patched baseline 15.8.4 "
                f"(upgrade to {PATCHED_SUMMARY})."
            ),
        )

    if 16 <= major < 26:
        return (
            True,
            ["CVE-2026-145393"],
            "26.7.4 / 27.3",
            f"macOS {ver_str} precedes patched baselines 26.7.4 / 27.3 for CVE-2026-145393.",
        )

    return (
        False,
        [],
        "27.3",
        f"macOS {ver_str} is newer than patched baseline 27.3.",
    )


class AppleMacOSAuditPlugin(BasePlugin):
    name = "apple_macos_cve_2026_145393_audit"
    description = (
        "Passive OS version compliance check for Apple macOS Sequoia, Tahoe, and "
        "Golden Gate critical validation flaws (CVE-2026-145393 / CVE-2026-132473, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "apple_macos_cve_2026_145393_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(MACOS_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _read_local_system_version_plist(
        self, plist_path: str = "/System/Library/CoreServices/SystemVersion.plist"
    ) -> Tuple[Optional[str], List[str]]:
        """Read macOS ProductVersion strictly read-only from SystemVersion.plist."""
        evidence: List[str] = []
        if not os.path.isfile(plist_path):
            return None, evidence
        try:
            with open(plist_path, "rb") as f:
                data = plistlib.load(f)
            if isinstance(data, dict):
                prod_name = str(data.get("ProductName") or "macOS")
                prod_ver = str(data.get("ProductVersion") or "").strip()
                build_ver = str(data.get("ProductBuildVersion") or "").strip()
                if prod_ver:
                    evidence.append(
                        f"Read-only {plist_path} metadata: {prod_name} {prod_ver}"
                        + (f" (build {build_ver})" if build_ver else "")
                    )
                    return prod_ver, evidence
        except Exception as e:
            evidence.append(f"Unable to read {plist_path}: {e}")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("macos_version") or self.options.get("version") or ""
        plist_path = self.options.get("plist_path") or "/System/Library/CoreServices/SystemVersion.plist"
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied macos_version option: {raw_version}")
        elif self.options.get("plist_path") or self.target.strip().lower() in ("localhost", "127.0.0.1", "::1"):
            local_ver, local_ev = self._read_local_system_version_plist(str(plist_path))
            evidence.extend(local_ev)
            raw_version = local_ver or ""

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MACOS_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine macOS version "
                    "(supply --version such as '15.8.3', '26.7.3', or '27.2' from MDM/endpoint inventory, "
                    "or run against localhost on a macOS host)."
                ),
                "remediation": f"Update affected macOS endpoints to {PATCHED_SUMMARY} or later.",
                "evidence": evidence,
            }

        parsed = parse_macos_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MACOS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized macOS version format: '{raw_version}'.",
                "remediation": f"Update affected macOS endpoints to {PATCHED_SUMMARY} or later.",
                "evidence": evidence,
            }

        vuln, matched_cves, fixed, reason = evaluate_macos_version(parsed)
        ver_display = format_macos_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Update macOS immediately to version {fixed} or later ({PATCHED_SUMMARY}).",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MACOS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Apple macOS CVE-2026-145393 / CVE-2026-132473 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target endpoint identifier, MDM asset ID, or localhost")
    parser.add_argument(
        "--version",
        dest="macos_version",
        help="macOS version string from MDM/inventory (e.g. '15.8.3', '26.7.3', '27.2')",
    )
    parser.add_argument(
        "--plist-path",
        dest="plist_path",
        help="Optional path to a SystemVersion.plist file for read-only local inspection",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.macos_version:
        opts["macos_version"] = args.macos_version
    if args.plist_path:
        opts["plist_path"] = args.plist_path
    print(AppleMacOSAuditPlugin(args.target, opts).run_audit())
