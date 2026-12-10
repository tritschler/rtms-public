#!/usr/bin/env python3
"""
RTMS Audit Plugin — Fortinet FortiAuthenticator Password Recovery Compliance Audit
Target CVE:
  - CVE-2026-149138 (CVSS v3.1: 9.1, Critical): Weak password recovery mechanism for
    forgotten password in Fortinet FortiAuthenticator allowing an unauthenticated
    attacker to gain unauthorized access to user accounts.

Affected Versions:
  - FortiAuthenticator 6.6.0 through 6.6.11 (patched in 6.6.12)
  - FortiAuthenticator 8.0.0 through 8.0.4 (patched in 8.0.5)

Strictly read-only passive version compliance check via FortiAuthenticator portal
metadata or supplied firmware version string. Does NOT trigger password recovery flows,
authenticate, or modify appliance settings.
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


FORTIAUTHENTICATOR_CVES: List[str] = ["CVE-2026-149138"]


def parse_fortiauthenticator_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Fortinet FortiAuthenticator firmware version string into (major, minor, patch).
    Examples:
      - '8.0.4' -> (8, 0, 4)
      - 'FortiAuthenticator v6.6.11-build1420' -> (6, 6, 11)
      - 'FortiAuthenticator-VM 8.0.2' -> (8, 0, 2)
      - '"version": "v6.6.10"' -> (6, 6, 10)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"fortiauthenticator(?:-[a-z0-9]+)?[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:fortiauthenticator_?version|firmware_?version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_fortiauthenticator_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate a FortiAuthenticator firmware version tuple against CVE-2026-149138.
    Returns (is_vulnerable, fixed_version, reason).
    """
    major, minor, patch = version
    ver_str = f"{major}.{minor}.{patch}"

    if (major, minor) == (6, 6) and 0 <= patch <= 11:
        fixed = "6.6.12"
        return (
            True,
            fixed,
            f"Fortinet FortiAuthenticator {ver_str} (6.6.0–6.6.11) is vulnerable to "
            f"CVE-2026-149138 (weak forgotten password recovery mechanism; CVSS v3.1 9.1, "
            f"fixed in {fixed}).",
        )
    if (major, minor) == (8, 0) and 0 <= patch <= 4:
        fixed = "8.0.5"
        return (
            True,
            fixed,
            f"Fortinet FortiAuthenticator {ver_str} (8.0.0–8.0.4) is vulnerable to "
            f"CVE-2026-149138 (weak forgotten password recovery mechanism; CVSS v3.1 9.1, "
            f"fixed in {fixed}).",
        )

    return (
        False,
        "8.0.5",
        f"Fortinet FortiAuthenticator {ver_str} is outside the affected firmware ranges for CVE-2026-149138.",
    )


class FortiAuthenticatorAuditPlugin(BasePlugin):
    name = "fortiauthenticator_cve_2026_149138_audit"
    description = (
        "Passive firmware version compliance check for Fortinet FortiAuthenticator weak "
        "password recovery mechanism (CVE-2026-149138, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "fortiauthenticator_cve_2026_149138_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-149138",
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

        for path in ("/login/", "/admin/login/", "/"):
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
            if "fortiauthenticator" in combined.lower():
                evidence.append(f"FortiAuthenticator indicators detected on {path}")
                parsed = parse_fortiauthenticator_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"FortiAuthenticator version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("fortiauthenticator_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied fortiauthenticator_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FORTIAUTHENTICATOR_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Fortinet FortiAuthenticator firmware version.",
                "remediation": (
                    "Check FortiAuthenticator firmware locally via `get system status` and "
                    "upgrade to 6.6.12+ or 8.0.5+."
                ),
                "evidence": evidence,
            }

        parsed = parse_fortiauthenticator_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FORTIAUTHENTICATOR_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized FortiAuthenticator version format: '{raw_version}'.",
                "remediation": "Upgrade FortiAuthenticator firmware to 6.6.12+ or 8.0.5+.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_fortiauthenticator_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(FORTIAUTHENTICATOR_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Fortinet FortiAuthenticator firmware to {fixed} or later immediately "
                    "and review self-service password recovery portal exposure."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(FORTIAUTHENTICATOR_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Fortinet FortiAuthenticator CVE-2026-149138 Passive Firmware Version Audit"
    )
    parser.add_argument("--target", required=True, help="Target FortiAuthenticator URL or hostname")
    parser.add_argument(
        "--version",
        dest="fortiauthenticator_version",
        help="Override detected FortiAuthenticator firmware version (e.g. 8.0.4)",
    )
    args = parser.parse_args()
    opts = (
        {"fortiauthenticator_version": args.fortiauthenticator_version}
        if args.fortiauthenticator_version
        else {}
    )
    print(FortiAuthenticatorAuditPlugin(args.target, opts).run_audit())
