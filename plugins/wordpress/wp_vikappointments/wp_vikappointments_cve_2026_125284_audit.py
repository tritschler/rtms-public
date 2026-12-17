#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress VikAppointments Arbitrary File Upload Compliance Audit
Target CVE:
  - CVE-2026-125284 (CVSS v3.1: 9.8, Critical): Arbitrary file upload vulnerability in the
    VikAppointments Services Booking Calendar WordPress plugin (`vikappointments`) in all
    versions up to and including 1.2.23 due to missing executable-extension validation.

Strictly read-only passive version check via WordPress static plugin metadata
(`readme.txt` or HTML asset query strings), read-only local WordPress directory
inspection, or supplied version string.
Does NOT upload files, submit forms, or modify target WordPress state.
"""

import argparse
import os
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


WP_VIKAPPOINTMENTS_CVES: List[str] = ["CVE-2026-125284"]
PLUGIN_SLUGS: Tuple[str, ...] = ("vikappointments",)


def parse_wp_vikappointments_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a VikAppointments WordPress plugin version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/vikappointments/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_vikappointments_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-125284 (<= 1.2.23, patched in 1.2.24+)."""
    if version <= (1, 2, 23):
        return True, "1.2.24"
    return False, "1.2.24"


class WPVikAppointmentsAuditPlugin(BasePlugin):
    name = "wp_vikappointments_cve_2026_125284_audit"
    description = (
        "Passive version compliance check for WordPress VikAppointments Services Booking Calendar "
        "arbitrary file upload flaw (CVE-2026-125284, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": self.name,
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-125284",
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

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = ["readme.txt", "vikappointments.php"]
        for slug in PLUGIN_SLUGS:
            candidate_files.extend(
                [
                    os.path.join("wp-content", "plugins", slug, "readme.txt"),
                    os.path.join("wp-content", "plugins", slug, "vikappointments.php"),
                ]
            )

        for rel_path in candidate_files:
            fpath = os.path.join(base_dir, rel_path)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(65536)
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {rel_path}: {e}")
                continue
            if rel_path in ("readme.txt", "vikappointments.php") and "vikappointments" not in content.lower():
                continue
            parsed = parse_wp_vikappointments_version(content)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {rel_path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        candidate_paths = ("/wp-content/plugins/vikappointments/readme.txt", "/")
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

            if path == "/" and "vikappointments" not in body.lower():
                continue
            parsed = parse_wp_vikappointments_version(body)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("plugin_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied plugin_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_VIKAPPOINTMENTS_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine VikAppointments plugin version.",
                "remediation": (
                    "Ensure VikAppointments (`vikappointments`) is updated to 1.2.24 or later, "
                    "or deactivate/remove the plugin until patched."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_vikappointments_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_VIKAPPOINTMENTS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized VikAppointments version format: '{raw_version}'.",
                "remediation": "Update VikAppointments (`vikappointments`) to 1.2.24 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_vikappointments_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(WP_VIKAPPOINTMENTS_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"VikAppointments {ver_display} is vulnerable to CVE-2026-125284 "
                    "(<= 1.2.23, arbitrary file upload due to missing executable-extension validation)."
                ),
                "remediation": (
                    f"Upgrade VikAppointments (`vikappointments`) immediately to version {fixed} or later."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(WP_VIKAPPOINTMENTS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"VikAppointments {ver_display} is patched ({fixed}+).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress VikAppointments CVE-2026-125284 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local WordPress directory"
    )
    parser.add_argument(
        "--version", dest="plugin_version", help="Override detected version string (e.g. 1.2.23)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local WordPress or plugin directory containing readme.txt",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.plugin_version:
        opts["plugin_version"] = args.plugin_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(WPVikAppointmentsAuditPlugin(args.target, opts).run_audit())
