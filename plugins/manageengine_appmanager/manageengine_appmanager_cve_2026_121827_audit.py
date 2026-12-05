#!/usr/bin/env python3
"""
RTMS Audit Plugin — ZohoCorp ManageEngine Applications Manager Compliance Audit
Target CVE (CVSS v3.1: 9.8 Critical):
  - CVE-2026-121827 (CVSS 9.8): Remote command execution vulnerability in the
    management socket affecting ZohoCorp ManageEngine Applications Manager
    versions 182800 and below (<= 182800).

Strictly read-only passive build/version compliance check via public HTTP/HTTPS
web portal metadata or supplied Applications Manager build number.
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


APPMANAGER_CVES: List[str] = ["CVE-2026-121827"]
MAX_AFFECTED_BUILD: int = 182800
FIXED_BUILD_BASELINE: str = "182801+"


def parse_appmanager_build(text: str) -> Optional[int]:
    """
    Parse a ZohoCorp ManageEngine Applications Manager 5- or 6-digit build number.
    Examples:
      - '182800' -> 182800
      - 'Build 182800' -> 182800
      - 'ManageEngine Applications Manager 18.2 (Build No: 182700)' -> 182700
      - '"buildNumber": "182801"' -> 182801
      - '/common.js?build=182800' -> 182800
    """
    if not text:
        return None

    cleaned = text.strip()

    patterns = [
        r'"(?:BUILD_NUMBER|buildNumber|build_no|buildNo|buildVersion|am_build|build)"\s*:\s*"?([1-9]\d{4,5})"?',
        r"\b(?:Build\s*(?:No|Number|#)?|buildNumber|build_number|buildVersion)\s*[:=#\-]?\s*['\"]?([1-9]\d{4,5})['\"]?\b",
        r"\?(?:build|buildno|ver|v)=([1-9]\d{4,5})\b",
        r"\bApplications\s+Manager(?:\s+\d+(?:\.\d+)*)?[\s(\-/:]+(?:Build\s*)?([1-9]\d{4,5})\b",
        r"^\s*v?([1-9]\d{4,5})\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            build_num = int(m.group(1))
            if 10000 <= build_num <= 999999:
                return build_num
    return None


def is_appmanager_build_vulnerable(
    build_num: int,
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate a ManageEngine Applications Manager build number against CVE-2026-121827:
      - <= 182800: Vulnerable (CVSS v3.1 9.8)
      - > 182800: Compliant against CVE-2026-121827
    Returns (is_vulnerable, fixed_baseline, matching_cves, max_cvss).
    """
    if build_num <= MAX_AFFECTED_BUILD:
        return True, FIXED_BUILD_BASELINE, list(APPMANAGER_CVES), 9.8
    return False, FIXED_BUILD_BASELINE, [], 0.0


class ManageEngineAppManagerAuditPlugin(BasePlugin):
    name = "manageengine_appmanager_cve_2026_121827_audit"
    description = (
        "Passive build compliance check for ZohoCorp ManageEngine Applications Manager "
        "management socket remote command execution (CVE-2026-121827, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "manageengine_appmanager_cve_2026_121827_audit",
            "description": (
                "Passive build compliance check for ZohoCorp ManageEngine Applications Manager "
                "management socket remote command execution (CVE-2026-121827, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-121827",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 9090))
        use_ssl = self.options.get("ssl")
        if use_ssl is None:
            scheme = "https" if port in (443, 8443, 9443) else "http"
        else:
            scheme = "https" if use_ssl else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_build(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        paths = (
            "/",
            "/index.do",
            "/webclient/common/jsp/home.jsp",
            "/AppManager/json/ListMGDetails",
        )
        for path in paths:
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
            if any(
                marker in lower_combined
                for marker in ("applications manager", "appmanager", "manageengine", "amserver")
            ):
                build_num = parse_appmanager_build(combined)
                if build_num is not None:
                    evidence.append(
                        f"ManageEngine Applications Manager build extracted passively from {path}: {build_num}"
                    )
                    return str(build_num), evidence
                evidence.append(
                    f"ManageEngine Applications Manager indicators observed on {path} (exact build not disclosed)"
                )

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_build = (
            self.options.get("appmanager_build")
            or self.options.get("build")
            or self.options.get("version")
        )
        evidence: List[str] = []

        if raw_build:
            evidence.append(f"Using supplied version/build option: {raw_build}")
        else:
            raw_build, probe_ev = self._probe_build(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_build:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APPMANAGER_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine ManageEngine Applications Manager build number.",
                "remediation": (
                    "Verify installed Applications Manager build in the Admin console or "
                    "AppManager build properties and upgrade above build 182800."
                ),
                "evidence": evidence,
            }

        build_num = parse_appmanager_build(str(raw_build))
        if build_num is None:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APPMANAGER_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized ManageEngine Applications Manager build format: '{raw_build}'.",
                "remediation": "Verify Applications Manager build number and upgrade above build 182800.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves, max_cvss = is_appmanager_build_vulnerable(build_num)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": str(build_num),
                "fixed_version": fixed,
                "finding": (
                    f"ZohoCorp ManageEngine Applications Manager build {build_num} (<= {MAX_AFFECTED_BUILD}) "
                    "is affected by CVE-2026-121827 (management socket RCE)."
                ),
                "remediation": (
                    "Upgrade ZohoCorp ManageEngine Applications Manager to a patched build above 182800 "
                    "and restrict network exposure of the management socket."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(APPMANAGER_CVES),
            "severity": "NONE",
            "detected_version": str(build_num),
            "fixed_version": fixed,
            "finding": (
                f"ZohoCorp ManageEngine Applications Manager build {build_num} "
                f"is above the affected <= {MAX_AFFECTED_BUILD} range."
            ),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ZohoCorp ManageEngine Applications Manager CVE-2026-121827 Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="appmanager_build", help="Override detected Applications Manager build number")
    args = parser.parse_args()
    opts = {"appmanager_build": args.appmanager_build} if args.appmanager_build else {}
    print(ManageEngineAppManagerAuditPlugin(args.target, opts).run_audit())
