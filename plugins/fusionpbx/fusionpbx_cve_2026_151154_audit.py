#!/usr/bin/env python3
"""
RTMS Audit Plugin — FusionPBX Inbound Fax Hook Compliance Audit
Target CVE:
  - CVE-2026-151154 (CVSS v4.0: 9.3, Critical): OS command injection vulnerability
    in the inbound fax hangup hook (`hangup_rx.lua`) of FusionPBX through 5.6.5.

Context & Relevance:
  FusionPBX is a widely deployed open-source multi-tenant PBX and VoIP management
  web interface built on top of FreeSWITCH. Because FusionPBX servers are often
  exposed to enterprise telephony networks and public SIP/HTTPS endpoints, verifying
  deployed versions passively is essential for defensive patch management.

Affected & Patched Versions:
  - Affected: FusionPBX <= 5.6.5 (through 5.6.5).
  - Patched: Releases newer than 5.6.5 (5.6.6+ or official upstream fix for `hangup_rx.lua`).

Strictly read-only passive version check via supplied version string, read-only local
installation metadata (`resources/classes/software.php`), or passive HTTP/HTTPS GET
inspection of public login/root pages. Does NOT interact with SIP/fax hooks, submit
credentials, or modify server state.
"""

import argparse
import os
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


FUSIONPBX_CVES: List[str] = ["CVE-2026-151154"]
MAX_AFFECTED_VERSION: Tuple[int, int, int] = (5, 6, 5)
DEFAULT_FIXED_VERSION: Tuple[int, int, int] = (5, 6, 6)
DEFAULT_FIXED_VERSION_STR = "5.6.6"


def format_fusionpbx_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def parse_fusionpbx_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a FusionPBX version string into (major, minor, patch).
    Examples:
      - '5.6.5' -> (5, 6, 5)
      - 'v5.6.6' -> (5, 6, 6)
      - 'FusionPBX 5.4.2' -> (5, 4, 2)
      - "return '5.6.5';" (from resources/classes/software.php) -> (5, 6, 5)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"function\s+version\s*\(\s*\)[^{]*\{[^}]*?return\s+['\"]v?(\d+)\.(\d+)(?:\.(\d+))?['\"]",
        r"FusionPBX[^0-9]{0,25}v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:software_version|fusionpbx_version)['\"]?\s*[:=]\s*['\"]?v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.DOTALL)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3) or 0)
            if 1 <= major <= 20:
                return (major, minor, patch)
    return None


def is_fusionpbx_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate a FusionPBX version tuple against CVE-2026-151154 (<= 5.6.5).
    Returns (is_vulnerable, fixed_version_str, reason).
    """
    ver_str = format_fusionpbx_version(version)
    threshold = fixed_override if fixed_override else DEFAULT_FIXED_VERSION
    fixed_str = format_fusionpbx_version(threshold)

    if version < threshold:
        return (
            True,
            fixed_str,
            (
                f"FusionPBX {ver_str} is at or below the affected release range "
                f"(<= 5.6.5, < {fixed_str}) for CVE-2026-151154 (CVSS v4.0: 9.3, "
                "OS command injection in inbound fax hangup hook)."
            ),
        )

    return (
        False,
        fixed_str,
        (
            f"FusionPBX {ver_str} is at or above the patched baseline ({fixed_str}) "
            "for CVE-2026-151154."
        ),
    )


class FusionPBXAuditPlugin(BasePlugin):
    name = "fusionpbx_cve_2026_151154_audit"
    description = (
        "Passive version compliance check for FusionPBX inbound fax hangup hook "
        "OS command injection vulnerability (CVE-2026-151154, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "fusionpbx_cve_2026_151154_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-151154",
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
        """Read-only inspection of FusionPBX local installation metadata."""
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            os.path.join("resources", "classes", "software.php"),
            "software.php",
            "composer.json",
        )
        for rel_path in candidate_files:
            fpath = os.path.join(base_dir, rel_path)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(262144)
            except Exception as e:
                evidence.append(f"Read-only local scan failed on {rel_path}: {e}")
                continue
            parsed = parse_fusionpbx_version(content)
            if parsed:
                ver_str = format_fusionpbx_version(parsed)
                evidence.append(f"Passively extracted FusionPBX version from {rel_path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively inspect public FusionPBX HTTP/HTTPS pages for exposed version metadata."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/login.php", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,*/*"},
                method="GET",
            )
            body = ""
            headers_str = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_str = str(resp.headers)
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    headers_str = str(e.headers)
                    body = e.read(65536).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            combined = f"{headers_str}\n{body}"
            if "fusionpbx" in combined.lower():
                parsed = parse_fusionpbx_version(combined)
                if parsed:
                    ver_str = format_fusionpbx_version(parsed)
                    evidence.append(f"Passively extracted FusionPBX version from {url}: {ver_str}")
                    return ver_str, evidence
                evidence.append(
                    f"FusionPBX fingerprint observed at {url}, but version string not publicly exposed."
                )
        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("fusionpbx_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied fusionpbx_version option: {raw_version}")
        elif project_dir:
            raw_version, local_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(local_ev)
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FUSIONPBX_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine FusionPBX version "
                    "(provide --version from FusionPBX System Status or --project-dir pointing to the FusionPBX install)."
                ),
                "remediation": (
                    f"Upgrade FusionPBX beyond 5.6.5 ({DEFAULT_FIXED_VERSION_STR}+ or apply the official "
                    "upstream patch for `hangup_rx.lua`) and review inbound fax configuration."
                ),
                "evidence": evidence,
            }

        parsed = parse_fusionpbx_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(FUSIONPBX_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized FusionPBX version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade FusionPBX to {DEFAULT_FIXED_VERSION_STR}+ or apply the upstream patch for `hangup_rx.lua`."
                ),
                "evidence": evidence,
            }

        fixed_override = None
        if self.options.get("fixed_version"):
            fixed_override = parse_fusionpbx_version(str(self.options["fixed_version"]))

        vuln, fixed, reason = is_fusionpbx_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = format_fusionpbx_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(FUSIONPBX_CVES),
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade FusionPBX to {fixed} or later (or apply the official upstream security fix "
                    "for the inbound fax hangup hook `hangup_rx.lua`) immediately."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(FUSIONPBX_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="FusionPBX CVE-2026-151154 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local FusionPBX installation directory"
    )
    parser.add_argument(
        "--version", dest="fusionpbx_version", help="Override detected FusionPBX version (e.g. 5.6.5)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local FusionPBX installation directory (e.g. /var/www/fusionpbx)",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.fusionpbx_version:
        opts["fusionpbx_version"] = args.fusionpbx_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(FusionPBXAuditPlugin(args.target, opts).run_audit())
