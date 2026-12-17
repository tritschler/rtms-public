#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress Gravity Forms Remote Code Execution Compliance Audit
Target CVE:
  - CVE-2026-121566 (CVSS v3.1: 9.8, Critical): Remote Code Execution in the Gravity Forms
    WordPress plugin (`gravityforms`) in all versions up to and including 3.2.2 due to
    insufficient authorization/validation in legacy REST API v1 key derivation and missing
    path canonicalization in copy_post_image. Patched in 3.2.3+.

Strictly read-only passive version check via WordPress static plugin metadata
(`change_log.txt`, `changelog.txt`, `readme.txt`, or HTML asset `?ver=` strings),
read-only local WordPress directory inspection, or supplied version string.
Does NOT submit forms, probe admin-ajax handlers, or modify target WordPress state.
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


WP_GRAVITYFORMS_RCE_CVES: List[str] = ["CVE-2026-121566"]
PLUGIN_SLUGS: Tuple[str, ...] = ("gravityforms",)


def parse_wp_gravityforms_rce_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a Gravity Forms WordPress plugin version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/gravityforms/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"###\s+(\d+)\.(\d+)(?:\.(\d+))?\s*(?:\||-|$)",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_gravityforms_rce_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-121566 (<= 3.2.2, patched in 3.2.3+)."""
    if version <= (3, 2, 2):
        return True, "3.2.3"
    return False, "3.2.3"


class WPGravityFormsRCEAuditPlugin(BasePlugin):
    name = "wp_gravityforms_rce_cve_2026_121566_audit"
    description = (
        "Passive version compliance check for WordPress Gravity Forms Remote Code Execution "
        "flaw (CVE-2026-121566, CVSS 9.8)"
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
            "cve": "CVE-2026-121566",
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

        candidate_files = ["change_log.txt", "changelog.txt", "readme.txt", "gravityforms.php"]
        for slug in PLUGIN_SLUGS:
            candidate_files.extend(
                [
                    os.path.join("wp-content", "plugins", slug, "change_log.txt"),
                    os.path.join("wp-content", "plugins", slug, "changelog.txt"),
                    os.path.join("wp-content", "plugins", slug, "readme.txt"),
                    os.path.join("wp-content", "plugins", slug, "gravityforms.php"),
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
                rel_path in ("readme.txt", "change_log.txt", "changelog.txt", "gravityforms.php")
                and "gravity forms" not in content.lower()
                and "gravityforms" not in content.lower()
            ):
                continue
            parsed = parse_wp_gravityforms_rce_version(content)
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
            "/wp-content/plugins/gravityforms/change_log.txt",
            "/wp-content/plugins/gravityforms/changelog.txt",
            "/wp-content/plugins/gravityforms/readme.txt",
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

            if path == "/" and "gravityforms" not in body.lower():
                continue
            parsed = parse_wp_gravityforms_rce_version(body)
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
                "cve": list(WP_GRAVITYFORMS_RCE_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Gravity Forms plugin version.",
                "remediation": (
                    "Ensure Gravity Forms (`gravityforms`) is updated to 3.2.3 or later, "
                    "and disable the legacy REST API v1 if unused."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_gravityforms_rce_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(WP_GRAVITYFORMS_RCE_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Gravity Forms version format: '{raw_version}'.",
                "remediation": "Update Gravity Forms (`gravityforms`) to 3.2.3 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_gravityforms_rce_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(WP_GRAVITYFORMS_RCE_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Gravity Forms {ver_display} is vulnerable to CVE-2026-121566 "
                    "(<= 3.2.2, Remote Code Execution via copy_post_image / legacy REST API v1)."
                ),
                "remediation": (
                    f"Upgrade Gravity Forms (`gravityforms`) immediately to version {fixed} or later, "
                    "and disable legacy REST API v1 or rotate its keys."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(WP_GRAVITYFORMS_RCE_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Gravity Forms {ver_display} is patched ({fixed}+) against CVE-2026-121566.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress Gravity Forms CVE-2026-121566 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local WordPress directory"
    )
    parser.add_argument(
        "--version", dest="plugin_version", help="Override detected version string (e.g. 3.2.2)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local WordPress or plugin directory containing change_log.txt / readme.txt",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.plugin_version:
        opts["plugin_version"] = args.plugin_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(WPGravityFormsRCEAuditPlugin(args.target, opts).run_audit())
