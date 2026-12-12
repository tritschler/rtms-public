#!/usr/bin/env python3
"""
RTMS Audit Plugin — SolarWinds Web Help Desk RCE Compliance Audit
Target CVEs:
  - CVE-2026-28333 (CVSS v3.1: 9.9, Critical): Authenticated remote code execution
    vulnerability in SolarWinds Web Help Desk when untrusted input is processed by
    the application.
  - CVE-2026-28334 (CVSS v3.1: 9.1, Critical): Admin-authenticated remote code
    execution vulnerability in SolarWinds Web Help Desk when untrusted input is
    processed by the application.

Context & Relevance:
  SolarWinds Web Help Desk (WHD) is an enterprise IT service management (ITSM) and
  ticketing server widely deployed across internal and perimeter corporate networks.
  Because ITSM portals handle privileged IT workflows and asset inventories, timely
  patch verification against critical remote code execution flaws is essential for
  defensive compliance and patch management.

Affected Versions:
  - SolarWinds Web Help Desk <= 2026.2.1 (including legacy 12.x branches).
  - Fixed in releases newer than 2026.2.1 (e.g. 2026.2.2+ / vendor security hotfix).

Strictly read-only passive version check via public HTTP/HTTPS login page metadata
and headers, or supplied version string. Does NOT authenticate, submit forms,
inject inputs, or modify server state.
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


SOLARWINDS_WHD_CVES: List[str] = ["CVE-2026-28333", "CVE-2026-28334"]
MAX_AFFECTED_VERSION: Tuple[int, int, int] = (2026, 2, 1)
DEFAULT_FIXED_VERSION: Tuple[int, int, int] = (2026, 2, 2)
DEFAULT_FIXED_VERSION_STR = "2026.2.2"


def parse_solarwinds_whd_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a SolarWinds Web Help Desk version string into (major, minor, patch).
    Supports both year-based releases (e.g. '2026.2.1', '2026.2.2') and legacy
    12.x releases (e.g. '12.8.3', '12.8.8.1234').
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"(?:Web\s*Help\s*Desk|WHD)[^0-9]{0,20}v?(\d{2,4})\.(\d+)(?:\.(\d+))?(?:\.\d+)?",
        r"(?:whdVersion|version|buildVersion)['\"]?\s*[:=]\s*['\"]?v?(\d{2,4})\.(\d+)(?:\.(\d+))?(?:\.\d+)?",
        r"^\s*v?(\d{2,4})\.(\d+)(?:\.(\d+))?(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3) or 0)
            if major in range(10, 20) or major in range(2020, 2100):
                return (major, minor, patch)
    return None


def is_solarwinds_whd_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate a SolarWinds Web Help Desk version tuple against CVE-2026-28333 & CVE-2026-28334.
    Affected range per NVD CPE: <= 2026.2.1 (including legacy 12.x releases).
    Returns (is_vulnerable, fixed_version_str, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    threshold = fixed_override if fixed_override else DEFAULT_FIXED_VERSION
    fixed_str = f"{threshold[0]}.{threshold[1]}.{threshold[2]}"

    if version < threshold:
        return (
            True,
            fixed_str,
            (
                f"SolarWinds Web Help Desk {ver_str} is at or below the affected release "
                f"threshold (< {fixed_str}) for CVE-2026-28333 (CVSS v3.1: 9.9) and "
                f"CVE-2026-28334 (CVSS v3.1: 9.1)."
            ),
        )

    return (
        False,
        fixed_str,
        (
            f"SolarWinds Web Help Desk {ver_str} is at or above the patched baseline "
            f"({fixed_str}) for CVE-2026-28333 and CVE-2026-28334."
        ),
    )


class SolarWindsWebHelpDeskAuditPlugin(BasePlugin):
    name = "solarwinds_web_help_desk_cve_2026_28333_audit"
    description = (
        "Passive version compliance check for SolarWinds Web Help Desk authenticated RCE "
        "vulnerabilities (CVE-2026-28333, CVE-2026-28334, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "solarwinds_web_help_desk_cve_2026_28333_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-28333, CVE-2026-28334",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively inspect public Web Help Desk login and landing pages for version metadata."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        probe_paths = [
            "/helpdesk/WebObjects/Helpdesk.woa",
            "/",
        ]
        for path in probe_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,*/*"},
                method="GET",
            )
            body = ""
            headers_text = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                if e.headers:
                    headers_text = "\n".join(f"{k}: {v}" for k, v in e.headers.items())
                try:
                    body = e.read(65536).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            combined = f"{headers_text}\n{body}"
            if "web help desk" in combined.lower() or "helpdesk.woa" in combined.lower():
                evidence.append(f"SolarWinds Web Help Desk fingerprint observed at {url}")
                parsed = parse_solarwinds_whd_version(combined)
                if parsed:
                    ver = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Passively extracted Web Help Desk version from {url}: {ver}")
                    return ver, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("whd_version") or self.options.get("version")
        fixed_override_raw = self.options.get("fixed_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied whd_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SOLARWINDS_WHD_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine SolarWinds Web Help Desk version "
                    "(provide --version from the WHD About panel or package inventory)."
                ),
                "remediation": (
                    f"Upgrade SolarWinds Web Help Desk beyond 2026.2.1 (e.g. {DEFAULT_FIXED_VERSION_STR}+ "
                    "or the latest SolarWinds security hotfix) and restrict portal exposure to trusted networks."
                ),
                "evidence": evidence,
            }

        parsed = parse_solarwinds_whd_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SOLARWINDS_WHD_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized SolarWinds Web Help Desk version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade SolarWinds Web Help Desk to {DEFAULT_FIXED_VERSION_STR}+ or apply "
                    "the latest SolarWinds security update."
                ),
                "evidence": evidence,
            }

        fixed_override = parse_solarwinds_whd_version(str(fixed_override_raw)) if fixed_override_raw else None
        vuln, fixed, reason = is_solarwinds_whd_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(SOLARWINDS_WHD_CVES),
                "severity": "CRITICAL",
                "cvss": 9.9,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade SolarWinds Web Help Desk to {fixed}+ (or apply the latest vendor "
                    "security patch addressing CVE-2026-28333 and CVE-2026-28334) immediately."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SOLARWINDS_WHD_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SolarWinds Web Help Desk CVE-2026-28333 / CVE-2026-28334 Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="whd_version", help="Override detected WHD version (e.g. 2026.2.1)")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional patched version threshold")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.whd_version:
        opts["whd_version"] = args.whd_version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    print(SolarWindsWebHelpDeskAuditPlugin(args.target, opts).run_audit())
