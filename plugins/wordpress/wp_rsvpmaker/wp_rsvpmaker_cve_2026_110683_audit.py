#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress RSVPMaker Privilege Escalation Compliance Audit
Target CVE:
  - CVE-2026-110683 (CVSS v3.1: 9.8, Critical): Missing capability check in the RSVPMaker
    WordPress plugin (`rsvpmaker`) in all versions up to and including 12.3.7 enabling
    unauthorized modification of site options leading to privilege escalation.

Strictly read-only passive version check via WordPress static plugin metadata
(`readme.txt` or HTML asset query strings), read-only local WordPress directory
inspection, or supplied version string.
Does NOT submit requests modifying WordPress options or user roles.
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


WP_RSVPMAKER_CVES: List[str] = ["CVE-2026-110683"]
PLUGIN_SLUGS: Tuple[str, ...] = ("rsvpmaker",)


def parse_wp_rsvpmaker_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse an RSVPMaker WordPress plugin version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/rsvpmaker/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_rsvpmaker_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-110683 (<= 12.3.7, patched in 12.3.8+)."""
    if version <= (12, 3, 7):
        return True, "12.3.8"
    return False, "12.3.8"


class WPRSVPMakerAuditPlugin(BasePlugin):
    name = "wp_rsvpmaker_cve_2026_110683_audit"
    description = (
        "Passive version compliance check for WordPress RSVPMaker missing capability check / "
        "privilege escalation flaw (CVE-2026-110683, CVSS 9.8)"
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
            "cve": "CVE-2026-110683",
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

        candidate_files = ["readme.txt", "rsvpmaker.php"]
        for slug in PLUGIN_SLUGS:
            candidate_files.extend(
                [
                    os.path.join("wp-content", "plugins", slug, "readme.txt"),
                    os.path.join("wp-content", "plugins", slug, "rsvpmaker.php"),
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
            if rel_path in ("readme.txt", "rsvpmaker.php") and "rsvpmaker" not in content.lower():
                continue
            parsed = parse_wp_rsvpmaker_version(content)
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

        candidate_paths = ("/wp-content/plugins/rsvpmaker/readme.txt", "/")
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

            if path == "/" and "rsvpmaker" not in body.lower():
                continue
            parsed = parse_wp_rsvpmaker_version(body)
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
                "cve": list(WP_RSVPMAKER_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine RSVPMaker plugin version.",
                "remediation": (
                    "Ensure RSVPMaker (`rsvpmaker`) is updated to 12.3.8 or later, "
                    "or deactivate/remove the plugin until patched."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_rsvpmaker_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_RSVPMAKER_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized RSVPMaker version format: '{raw_version}'.",
                "remediation": "Update RSVPMaker (`rsvpmaker`) to 12.3.8 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_rsvpmaker_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(WP_RSVPMAKER_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"RSVPMaker {ver_display} is vulnerable to CVE-2026-110683 "
                    "(<= 12.3.7, missing capability check enabling unauthorized option modification)."
                ),
                "remediation": (
                    f"Upgrade RSVPMaker (`rsvpmaker`) immediately to version {fixed} or later "
                    "and verify WordPress default role / registration settings."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(WP_RSVPMAKER_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"RSVPMaker {ver_display} is patched ({fixed}+).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress RSVPMaker CVE-2026-110683 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local WordPress directory"
    )
    parser.add_argument(
        "--version", dest="plugin_version", help="Override detected version string (e.g. 12.3.7)"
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
    print(WPRSVPMakerAuditPlugin(args.target, opts).run_audit())
