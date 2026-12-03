#!/usr/bin/env python3
"""
RTMS Audit Plugin — Dolibarr ERP CRM WebDAV Authentication & Path Traversal Audit
Target CVE:
  - CVE-2026-142691 (CVSS v4.0: 9.2, Critical): Authentication bypass and path
    traversal vulnerability in htdocs/dav/fileserver.php of Dolibarr ERP CRM
    versions 8.0.0 through 24.0.4 when DAV_ALLOW_PUBLIC_DIR is enabled.

Affected Versions:
  - Dolibarr ERP CRM 8.0.0 through 24.0.4 (Fixed in 24.0.5+)

Strictly read-only passive version compliance check via public login page metadata,
HTML generator tags, static asset query parameters, or supplied version string.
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


DOLIBARR_CVES: List[str] = ["CVE-2026-142691"]


def parse_dolibarr_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Dolibarr ERP CRM version string into (major, minor, patch).
    Examples:
      - '<meta name="generator" content="Dolibarr 24.0.4 (https://www.dolibarr.org)">' -> (24, 0, 4)
      - 'Dolibarr 20.0.2' -> (20, 0, 2)
      - 'style.css.php?version=24.0.5' -> (24, 0, 5)
      - '24.0.4' -> (24, 0, 4)
    """
    if not text:
        return None

    patterns = [
        r'content\s*=\s*["\']Dolibarr\s+v?(\d+)\.(\d+)(?:\.(\d+))?',
        r'\bDolibarr(?:\s+ERP(?:/|\s+)CRM)?[\s:/v-]+(\d+)\.(\d+)(?:\.(\d+))?\b',
        r'(?:css\.php|js\.php)[^"\'>\s]*[?&]version=(\d+)\.(\d+)(?:\.(\d+))?',
        r'^\s*v?(\d+)\.(\d+)(?:\.(\d+))?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_dolibarr_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-142691:
      - Affected: 8.0.0 <= version <= 24.0.4
      - Fixed: 24.0.5
    """
    if (8, 0, 0) <= version <= (24, 0, 4):
        return True, "24.0.5"
    return False, "24.0.5"


class DolibarrAuditPlugin(BasePlugin):
    name = "dolibarr_cve_2026_142691_audit"
    description = (
        "Passive version compliance check for Dolibarr ERP CRM authentication bypass and "
        "path traversal (CVE-2026-142691, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "dolibarr_cve_2026_142691_audit",
            "description": (
                "Passive version compliance check for Dolibarr ERP CRM authentication bypass and "
                "path traversal (CVE-2026-142691, CVSS 9.2)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-142691",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/index.php", "/htdocs/index.php"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/xhtml+xml,*/*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if "dolibarr" in combined.lower() or "dolidate" in combined.lower():
                parsed = parse_dolibarr_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Dolibarr version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Dolibarr indicators observed on {path} (exact version concealed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("dolibarr_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied dolibarr_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DOLIBARR_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Dolibarr ERP CRM version.",
                "remediation": (
                    "Upgrade Dolibarr ERP CRM to version 24.0.5 or later and disable "
                    "DAV_ALLOW_PUBLIC_DIR unless strictly required."
                ),
                "evidence": evidence,
            }

        parsed = parse_dolibarr_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DOLIBARR_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Dolibarr version format: '{raw_version}'.",
                "remediation": "Upgrade Dolibarr ERP CRM to version 24.0.5 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_dolibarr_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(DOLIBARR_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Dolibarr ERP CRM {ver_display} is within the affected range (8.0.0–24.0.4) "
                    f"for CVE-2026-142691 (WebDAV authentication bypass and path traversal)."
                ),
                "remediation": (
                    f"Upgrade Dolibarr ERP CRM to version {fixed} or later immediately and "
                    f"review WebDAV public directory configuration (DAV_ALLOW_PUBLIC_DIR)."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(DOLIBARR_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Dolibarr ERP CRM {ver_display} is not within the affected range for CVE-2026-142691.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Dolibarr ERP CRM CVE-2026-142691 Passive Version Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="dolibarr_version", help="Override detected Dolibarr version string")
    args = parser.parse_args()
    opts = {"dolibarr_version": args.dolibarr_version} if args.dolibarr_version else {}
    print(DolibarrAuditPlugin(args.target, opts).run_audit())
