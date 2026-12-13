#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress Zombify File Upload Compliance Audit
Target CVE:
  - CVE-2025-8387 (CVSS v3.1: 9.8, Critical): Missing file-type validation in
    the Zombify WordPress plugin (`zombify`, function `zf_createFileFromChunks`)
    in all versions up to and including 1.7.5.

Strictly read-only passive version check via WordPress static plugin metadata
(`readme.txt` or HTML asset query strings) or supplied version string.
Does NOT upload files, authenticate, or modify the target WordPress instance.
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


def parse_wp_zombify_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a Zombify WordPress plugin version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/zombify/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_zombify_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2025-8387 (<= 1.7.5, patched in > 1.7.5)."""
    if version <= (1, 7, 5):
        return True, "1.7.6"
    return False, "1.7.6"


class WPZombifyAuditPlugin(BasePlugin):
    name = "wp_zombify_cve_2025_8387_audit"
    description = (
        "Passive version compliance check for WordPress Zombify missing "
        "file-type validation flaw (CVE-2025-8387, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "wp_zombify_cve_2025_8387_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2025-8387",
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

        candidate_paths = (
            "/wp-content/plugins/zombify/readme.txt",
            "/",
        )
        for path in candidate_paths:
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

            if path == "/" and "zombify" not in body.lower():
                continue
            parsed = parse_wp_zombify_version(body)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("plugin_version") or self.options.get("version")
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
                "cve": ["CVE-2025-8387"],
                "severity": "INFO",
                "finding": "Could not passively determine Zombify plugin version.",
                "remediation": (
                    "Ensure the Zombify WordPress plugin (`zombify`) is updated above 1.7.5 "
                    "(1.7.6+) or deactivated/removed if no patched release is available."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_zombify_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2025-8387"],
                "severity": "INFO",
                "finding": f"Unrecognized Zombify version format: '{raw_version}'.",
                "remediation": (
                    "Update Zombify above 1.7.5 (1.7.6+) or deactivate/remove the plugin "
                    "if no patched release is available."
                ),
                "evidence": evidence,
            }

        vuln, fixed = is_wp_zombify_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2025-8387"],
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Zombify {ver_display} is vulnerable to CVE-2025-8387 "
                    f"(<= 1.7.5, missing file-type validation during file upload)."
                ),
                "remediation": (
                    f"Upgrade Zombify to version {fixed} or later immediately, "
                    "or deactivate/remove the plugin until a vendor patch is applied."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2025-8387"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Zombify {ver_display} is above affected version 1.7.5 ({fixed}+).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WordPress Zombify CVE-2025-8387 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="plugin_version", help="Override detected version string")
    args = parser.parse_args()
    opts = {"plugin_version": args.plugin_version} if args.plugin_version else {}
    print(WPZombifyAuditPlugin(args.target, opts).run_audit())
