#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress Front End Users Privilege Escalation Compliance Audit
Target CVE:
  - CVE-2026-83529 (CVSS v3.1: 9.8, Critical): Privilege escalation via account takeover
    in the Front End Users WordPress plugin (`front-end-only-users`, vendor Rustaurius)
    in all versions up to and including 3.2.35 due to insufficient user identity
    validation prior to updating account details.

Strictly read-only passive version check via WordPress static plugin metadata
(`readme.txt` or HTML asset query strings), read-only local WordPress directory
inspection, or supplied version string.
Does NOT submit forms, authenticate, or modify user accounts on the target WordPress instance.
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


WP_FEU_CVES: List[str] = ["CVE-2026-83529"]
PLUGIN_SLUGS: Tuple[str, ...] = ("front-end-only-users", "front-end-users")


def parse_wp_front_end_users_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a Front End Users WordPress plugin version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/(?:front-end-only-users|front-end-users)/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_front_end_users_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-83529 (<= 3.2.35, patched in 3.2.36+)."""
    if version <= (3, 2, 35):
        return True, "3.2.36"
    return False, "3.2.36"


class WPFrontEndUsersAuditPlugin(BasePlugin):
    name = "wp_front_end_users_cve_2026_83529_audit"
    description = (
        "Passive version compliance check for WordPress Front End Users privilege "
        "escalation / account takeover flaw (CVE-2026-83529, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "wp_front_end_users_cve_2026_83529_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-83529",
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

        candidate_files = [
            "readme.txt",
            "Main.php",
            "front-end-only-users.php",
        ]
        for slug in PLUGIN_SLUGS:
            candidate_files.extend(
                [
                    os.path.join("wp-content", "plugins", slug, "readme.txt"),
                    os.path.join("wp-content", "plugins", slug, "Main.php"),
                    os.path.join("wp-content", "plugins", slug, f"{slug}.php"),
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
            if (
                rel_path in ("readme.txt", "Main.php")
                and "front end" not in content.lower()
                and "front-end" not in content.lower()
            ):
                continue
            parsed = parse_wp_front_end_users_version(content)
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

        candidate_paths = (
            "/wp-content/plugins/front-end-only-users/readme.txt",
            "/wp-content/plugins/front-end-users/readme.txt",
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

            if path == "/" and not any(slug in body.lower() for slug in PLUGIN_SLUGS):
                continue
            parsed = parse_wp_front_end_users_version(body)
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
                "cve": list(WP_FEU_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Front End Users plugin version.",
                "remediation": (
                    "Ensure the Front End Users WordPress plugin (`front-end-only-users`) "
                    "is updated to 3.2.36 or later, or deactivated/removed if unpatched."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_front_end_users_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_FEU_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Front End Users version format: '{raw_version}'.",
                "remediation": (
                    "Update Front End Users (`front-end-only-users`) to 3.2.36 or later, "
                    "or deactivate/remove the plugin until a vendor patch is applied."
                ),
                "evidence": evidence,
            }

        vuln, fixed = is_wp_front_end_users_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(WP_FEU_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Front End Users {ver_display} is vulnerable to CVE-2026-83529 "
                    "(<= 3.2.35, insufficient user identity validation enabling account takeover)."
                ),
                "remediation": (
                    f"Upgrade Front End Users (`front-end-only-users`) to version {fixed} or later "
                    "immediately, or deactivate/remove the plugin until patched."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(WP_FEU_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": (
                f"Front End Users {ver_display} is above affected version 3.2.35 ({fixed}+)."
            ),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress Front End Users CVE-2026-83529 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local WordPress directory"
    )
    parser.add_argument(
        "--version", dest="plugin_version", help="Override detected version string (e.g. 3.2.35)"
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
    print(WPFrontEndUsersAuditPlugin(args.target, opts).run_audit())
