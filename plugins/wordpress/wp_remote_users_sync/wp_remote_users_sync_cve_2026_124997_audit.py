#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress WP Remote Users Sync Privilege Escalation Audit
Target CVE:
  - CVE-2026-124997 (CVSS 9.8, Critical): Insufficient identity attestation in password
    synchronization of WP Remote Users Sync (wp-remote-users-sync) <= 2.3.0.

Strictly read-only passive version check via WordPress static plugin metadata.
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


def parse_wp_remote_users_sync_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a WP Remote Users Sync version string (e.g. '2.3.0', '2.3.1') into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/wp-remote-users-sync/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_remote_users_sync_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-124997 (<= 2.3.0)."""
    if version <= (2, 3, 0):
        return True, "2.3.1"
    return False, "2.3.1"


class WPRemoteUsersSyncAuditPlugin(BasePlugin):
    name = "wp_remote_users_sync_cve_2026_124997_audit"
    description = (
        "Passive version check for WordPress WP Remote Users Sync privilege escalation "
        "(CVE-2026-124997, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "wp_remote_users_sync_cve_2026_124997_audit",
            "description": (
                "Passive version check for WordPress WP Remote Users Sync privilege escalation "
                "(CVE-2026-124997, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-124997",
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

        for path in ("/wp-content/plugins/wp-remote-users-sync/readme.txt", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path == "/" and "wp-remote-users-sync" not in body.lower():
                continue
            parsed = parse_wp_remote_users_sync_version(body)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("plugin_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied plugin_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-124997"],
                "severity": "INFO",
                "finding": "Could not passively determine WP Remote Users Sync plugin version.",
                "remediation": "Ensure WP Remote Users Sync (wp-remote-users-sync) is updated to 2.3.1 or later.",
                "evidence": evidence,
            }

        parsed = parse_wp_remote_users_sync_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-124997"],
                "severity": "INFO",
                "finding": f"Unrecognized WP Remote Users Sync version format: '{raw_version}'.",
                "remediation": "Update WP Remote Users Sync to 2.3.1 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_remote_users_sync_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-124997"],
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"WP Remote Users Sync {ver_display} is vulnerable to CVE-2026-124997 "
                    f"(<= 2.3.0, insufficient identity verification in password sync)."
                ),
                "remediation": f"Upgrade WP Remote Users Sync to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-124997"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"WP Remote Users Sync {ver_display} is at or above patched version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WordPress WP Remote Users Sync CVE-2026-124997 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="plugin_version", help="Override detected version string")
    args = parser.parse_args()
    opts = {"plugin_version": args.plugin_version} if args.plugin_version else {}
    print(WPRemoteUsersSyncAuditPlugin(args.target, opts).run_audit())
