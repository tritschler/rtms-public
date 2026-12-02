#!/usr/bin/env python3
"""
RTMS Audit Plugin — ZITADEL IAM Login V2 Authentication & Session Compliance Audit
Target CVEs:
  - CVE-2026-140409 (CVSS v4.0: 9.1, Critical): Missing authentication in ZITADEL
    Login V2 internal server functions in ZITADEL 4.0.0 before 4.20.3.
  - CVE-2026-140412 (CVSS v4.0: 9.1, Critical): Insufficient OIDC and SAML session
    verification in ZITADEL 4.0.0 before 4.20.3.

Affected Versions:
  - ZITADEL 4.0.0 through < 4.20.3 (Fixed in 4.20.3+)

Strictly read-only passive version compliance check via public ZITADEL metadata
endpoints, HTTP headers, or supplied version string.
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


ZITADEL_CVES: List[str] = ["CVE-2026-140409", "CVE-2026-140412"]


def parse_zitadel_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a ZITADEL version string into (major, minor, patch).
    Examples:
      - '4.20.2' -> (4, 20, 2)
      - 'v4.20.3' -> (4, 20, 3)
      - 'ZITADEL/4.19.0' -> (4, 19, 0)
      - '{"version": "v4.18.1"}' -> (4, 18, 1)
    """
    if not text:
        return None

    patterns = [
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?["\']',
        r'\bzitadel[/\s:]+v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\b',
        r'^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_zitadel_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-140409 and CVE-2026-140412:
      - Affected: 4.0.0 <= version < 4.20.3
      - Fixed: 4.20.3
    """
    if (4, 0, 0) <= version < (4, 20, 3):
        return True, "4.20.3"
    return False, "4.20.3"


class ZitadelAuditPlugin(BasePlugin):
    name = "zitadel_cve_2026_140409_audit"
    description = (
        "Passive version compliance check for ZITADEL Login V2 authentication and OIDC/SAML session flaws "
        "(CVE-2026-140409, CVE-2026-140412, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "zitadel_cve_2026_140409_audit",
            "description": (
                "Passive version compliance check for ZITADEL Login V2 authentication and OIDC/SAML session flaws "
                "(CVE-2026-140409, CVE-2026-140412, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-140409, CVE-2026-140412",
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

        candidate_paths = (
            "/debug/healthz",
            "/ui/console/assets/environment.json",
            "/.well-known/openid-configuration",
            "/",
        )
        for path in candidate_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json,text/html,*/*",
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
            if "zitadel" in combined.lower():
                evidence.append(f"ZITADEL service detected on {path}")
                parsed = parse_zitadel_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"ZITADEL version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("zitadel_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied zitadel_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ZITADEL_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine ZITADEL version.",
                "remediation": "Upgrade ZITADEL 4.x deployments to version 4.20.3 or later.",
                "evidence": evidence,
            }

        parsed = parse_zitadel_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ZITADEL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized ZITADEL version format: '{raw_version}'.",
                "remediation": "Upgrade ZITADEL 4.x deployments to version 4.20.3 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_zitadel_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(ZITADEL_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"ZITADEL {ver_display} is vulnerable to CVE-2026-140409 and CVE-2026-140412 "
                    f"(Login V2 missing authentication and OIDC/SAML session verification flaws, fixed in {fixed})."
                ),
                "remediation": f"Upgrade ZITADEL to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ZITADEL_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"ZITADEL {ver_display} is not within the affected 4.0.0–<4.20.3 version range.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ZITADEL CVE-2026-140409 / CVE-2026-140412 Passive Audit")
    parser.add_argument("--target", required=True, help="Target ZITADEL URL or hostname")
    parser.add_argument("--version", dest="zitadel_version", help="Override detected ZITADEL version string")
    args = parser.parse_args()
    opts = {"zitadel_version": args.zitadel_version} if args.zitadel_version else {}
    print(ZitadelAuditPlugin(args.target, opts).run_audit())
