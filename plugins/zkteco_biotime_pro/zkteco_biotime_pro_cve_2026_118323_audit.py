#!/usr/bin/env python3
"""
RTMS Audit Plugin — ZKTeco BioTime Pro 2-CVE Critical Compliance Audit
Target CVEs (2 Critical CVEs, CVSS v4.0: 9.3):
  - CVE-2026-118323 (CVSS 9.3): Improper neutralization of special elements used
    in an OS command in the language-management endpoint (BioTime Pro < 2.0.2).
  - CVE-2026-118325 (CVSS 9.3): Hard-coded cryptographic key and initialization
    vector in password reset token validation (BioTime Pro < 2.0.2).

Strictly read-only passive version compliance check via public HTTP/HTTPS
web portal metadata or supplied ZKTeco BioTime Pro version string.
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


BIOTIME_PRO_CVES: List[str] = [
    "CVE-2026-118323",
    "CVE-2026-118325",
]
FIXED_VERSION: Tuple[int, int, int] = (2, 0, 2)
FIXED_VERSION_STR: str = "2.0.2"


def parse_biotime_pro_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a ZKTeco BioTime Pro version string into (major, minor, patch).
    Examples:
      - '2.0.1' -> (2, 0, 1)
      - 'ZKTeco BioTime Pro v2.0.2' -> (2, 0, 2)
      - 'BioTime Pro 2.0.0.1450' -> (2, 0, 0)
      - '"version": "2.0.1"' -> (2, 0, 1)
      - 'Version 2.0' -> (2, 0, 0)
    """
    if not text:
        return None

    cleaned = text.strip()

    patterns = [
        r"\b(?:ZKTeco\s+)?BioTime\s*Pro[\s/:_\-]*v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)?\b",
        r'"(?:biotime_?version|app_?version|version)"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?[^"]*"',
        r"\bVersion[\s:=]+v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)?\b",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[.\-][A-Za-z0-9._\-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3)) if m.group(3) else 0
            return (major, minor, patch)
    return None


def is_biotime_pro_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate a ZKTeco BioTime Pro version against CVE-2026-118323 & CVE-2026-118325:
      - < 2.0.2: Vulnerable to both CVEs (CVSS v4.0 9.3)
      - >= 2.0.2: Compliant against both CVEs
    Returns (is_vulnerable, fixed_version, matching_cves, max_cvss).
    """
    if version < FIXED_VERSION:
        return True, FIXED_VERSION_STR, list(BIOTIME_PRO_CVES), 9.3
    return False, FIXED_VERSION_STR, [], 0.0


class ZKTecoBioTimeProAuditPlugin(BasePlugin):
    name = "zkteco_biotime_pro_cve_2026_118323_audit"
    description = (
        "Passive version compliance check for ZKTeco BioTime Pro OS command injection "
        "and hard-coded password reset cryptographic key (CVE-2026-118323, CVE-2026-118325, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "zkteco_biotime_pro_cve_2026_118323_audit",
            "description": (
                "Passive version compliance check for ZKTeco BioTime Pro OS command injection "
                "and hard-coded password reset cryptographic key (CVE-2026-118323, CVE-2026-118325, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": ", ".join(BIOTIME_PRO_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8081))
        use_ssl = self.options.get("ssl")
        if use_ssl is None:
            scheme = "https" if port in (443, 8443) else "http"
        else:
            scheme = "https" if use_ssl else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/login/", "/api/version/", "/iclock/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            lower_combined = combined.lower()
            if any(marker in lower_combined for marker in ("biotime", "zkteco", "iclock")):
                parsed = parse_biotime_pro_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"ZKTeco BioTime Pro version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"ZKTeco BioTime Pro indicators observed on {path} (exact version not disclosed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("biotime_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied biotime_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(BIOTIME_PRO_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine ZKTeco BioTime Pro version.",
                "remediation": (
                    "Check installed ZKTeco BioTime Pro release and upgrade to version 2.0.2 or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_biotime_pro_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(BIOTIME_PRO_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized ZKTeco BioTime Pro version format: '{raw_version}'.",
                "remediation": "Verify ZKTeco BioTime Pro release and upgrade to version 2.0.2 or later.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves, max_cvss = is_biotime_pro_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"ZKTeco BioTime Pro {ver_display} (< {fixed}) is affected by {len(matched_cves)} "
                    f"critical CVE(s): {', '.join(matched_cves)}."
                ),
                "remediation": (
                    f"Upgrade ZKTeco BioTime Pro to version {fixed} or later immediately "
                    "and restrict management portal network exposure."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(BIOTIME_PRO_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"ZKTeco BioTime Pro {ver_display} meets or exceeds the patched baseline ({fixed}).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ZKTeco BioTime Pro CVE-2026-118323 & CVE-2026-118325 Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="biotime_version", help="Override detected BioTime Pro version string")
    args = parser.parse_args()
    opts = {"biotime_version": args.biotime_version} if args.biotime_version else {}
    print(ZKTecoBioTimeProAuditPlugin(args.target, opts).run_audit())
