#!/usr/bin/env python3
"""
RTMS Audit Plugin — dotCMS 8-CVE Critical Compliance Audit
Target CVEs (8 Critical CVEs, CVSS v4.0: 9.0–9.4):
  - CVE-2026-126099 (CVSS 9.4): Velocity template sandbox (SecureIntrospectorImpl) container access
    (Mainline < 26.11.06-03; 25.07.10 LTS < v28).
  - CVE-2026-115523 (CVSS 9.4): Legacy push-publishing authorization & bundle filename validation
    (Mainline < 26.10.19-01; 25.07.10 LTS < v22).
  - CVE-2026-64884  (CVSS 9.4): Velocity template sandbox restricted-class check bypass
    (Mainline < 26.09.23-01; 25.07.10 LTS < v21).
  - CVE-2026-64883  (CVSS 9.4): WebDAV interface temporary-file COPY/MOVE path traversal
    (Mainline < 26.10.19-01; 25.07.10 LTS < v21).
  - CVE-2026-126106 (CVSS 9.2): Native password check (LoginFactory.passwordMatch) auth bypass
    (Mainline < 26.11.09-01; 25.07.10 LTS < v28).
  - CVE-2026-115977 (CVSS 9.2): Bundled dotSAML plugin SAML response verification bypass
    (Mainline < 26.10.22-01; 25.07.10 LTS < v24).
  - CVE-2026-115991 (CVSS 9.2): Content lock-check endpoints sensitive user record exposure
    (Mainline < 26.10.23-02; 25.07.10 LTS < v23).
  - CVE-2026-126111 (CVSS 9.0): Velocity $xslttool XSLT transformer missing secure processing
    (Mainline < 26.11.02-01; 25.07.10 LTS < v28).

Strictly read-only passive version compliance check via public HTTP/API metadata
or supplied dotCMS version string.
"""

import argparse
import json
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


# (cve_id, cvss, mainline_fixed_tuple, lts_25_07_10_fixed_v)
DOTCMS_ADVISORIES: List[Tuple[str, float, Tuple[int, int, int, int], int]] = [
    ("CVE-2026-126099", 9.4, (26, 11, 6, 3), 28),
    ("CVE-2026-115523", 9.4, (26, 10, 19, 1), 22),
    ("CVE-2026-64884", 9.4, (26, 9, 23, 1), 21),
    ("CVE-2026-64883", 9.4, (26, 10, 19, 1), 21),
    ("CVE-2026-126106", 9.2, (26, 11, 9, 1), 28),
    ("CVE-2026-115977", 9.2, (26, 10, 22, 1), 24),
    ("CVE-2026-115991", 9.2, (26, 10, 23, 2), 23),
    ("CVE-2026-126111", 9.0, (26, 11, 2, 1), 28),
]

DOTCMS_CVES: List[str] = [entry[0] for entry in DOTCMS_ADVISORIES]


def parse_dotcms_version(text: str) -> Optional[Tuple[str, Tuple[int, int, int, int]]]:
    """
    Parse a dotCMS version string into (branch, version_tuple).
    Branches:
      - 'lts': 25.07.10 LTS line -> ('lts', (25, 7, 10, lts_v))
      - 'mainline': standard / calendar releases -> ('mainline', (major, minor, patch, rev))

    Examples:
      - '26.11.03-01' -> ('mainline', (26, 11, 3, 1))
      - 'dotCMS 26.11.09-01' -> ('mainline', (26, 11, 9, 1))
      - '25.07.10 LTS v24' -> ('lts', (25, 7, 10, 24))
      - '25.07.10_lts_v28' -> ('lts', (25, 7, 10, 28))
      - '25.07.10 LTS' -> ('lts', (25, 7, 10, 0))
      - '23.01' -> ('mainline', (23, 1, 0, 0))
      - '5.3.8' -> ('mainline', (5, 3, 8, 0))
    """
    if not text:
        return None

    cleaned = text.strip()

    # 1. Check 25.07.10 LTS formats first
    lts_patterns = [
        r"\b25\.0?7\.10[\s._\-]*(?:lts|LTS)[\s._\-]*v?(\d+)\b",
        r"\b25\.0?7\.10[\s._\-]+v(\d+)\b",
        r"\b25\.0?7\.10[\s._\-]*(?:lts|LTS)\b",
    ]
    for pat in lts_patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            lts_rev = int(m.group(1)) if m.lastindex else 0
            return ("lts", (25, 7, 10, lts_rev))

    # 2. Check explicit dotCMS / JSON version markers
    labeled_patterns = [
        r'"(?:version|dotcms_?version|serverVersion)"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-_](\d+))?[^"]*"',
        r"\bX-dotCMS-Version\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-_](\d+))?\b",
        r"\bdotCMS[\s/:_-]+(?:Enterprise[\s]+|Community[\s]+)?v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-_](\d+))?\b",
    ]
    for pat in labeled_patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3)) if m.group(3) else 0
            rev = int(m.group(4)) if m.group(4) else 0
            return ("mainline", (major, minor, patch, rev))

    # 3. Check standalone version string (e.g. --version 26.11.03-01 or 24.12.27-01 or 23.01)
    standalone = re.match(
        r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-_](\d+))?(?:[-_][A-Za-z0-9._\-]+)?$",
        cleaned,
        re.IGNORECASE,
    )
    if standalone:
        major = int(standalone.group(1))
        minor = int(standalone.group(2))
        patch = int(standalone.group(3)) if standalone.group(3) else 0
        rev = int(standalone.group(4)) if standalone.group(4) else 0
        return ("mainline", (major, minor, patch, rev))

    return None


def format_dotcms_version(parsed: Tuple[str, Tuple[int, int, int, int]]) -> str:
    branch, ver = parsed
    if branch == "lts":
        if ver[3] > 0:
            return f"25.07.10 LTS v{ver[3]}"
        return "25.07.10 LTS"
    if ver[3] > 0:
        return f"{ver[0]}.{ver[1]:02d}.{ver[2]:02d}-{ver[3]:02d}"
    return f"{ver[0]}.{ver[1]:02d}.{ver[2]:02d}" if ver[0] >= 20 else f"{ver[0]}.{ver[1]}.{ver[2]}"


def is_dotcms_version_vulnerable(
    parsed: Tuple[str, Tuple[int, int, int, int]],
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate a parsed dotCMS version against the 8 critical advisories.
    Returns (is_vulnerable, fixed_baseline, matching_cves, max_cvss).
    """
    branch, ver = parsed
    matched: List[str] = []
    max_cvss = 0.0

    if branch == "lts":
        lts_v = ver[3]
        fixed_baseline = "25.07.10 LTS v28"
        for cve_id, cvss, _, lts_fix in DOTCMS_ADVISORIES:
            if lts_v < lts_fix:
                matched.append(cve_id)
                if cvss > max_cvss:
                    max_cvss = cvss
        return (len(matched) > 0), fixed_baseline, matched, max_cvss

    fixed_baseline = "26.11.09-01"
    for cve_id, cvss, mainline_fix, _ in DOTCMS_ADVISORIES:
        if ver < mainline_fix:
            matched.append(cve_id)
            if cvss > max_cvss:
                max_cvss = cvss
    return (len(matched) > 0), fixed_baseline, matched, max_cvss


class DotCMSAuditPlugin(BasePlugin):
    name = "dotcms_cve_2026_126099_audit"
    description = (
        "Passive version compliance check for dotCMS Velocity sandbox, WebDAV path traversal, "
        "push-publishing, SAML, lock-check, and native auth bypass advisories (8 CVEs, CVSS 9.4)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "dotcms_cve_2026_126099_audit",
            "description": (
                "Passive version compliance check for dotCMS Velocity sandbox, WebDAV path traversal, "
                "push-publishing, SAML, lock-check, and native auth bypass advisories (8 CVEs, CVSS 9.4)"
            ),
            "severity": "CRITICAL",
            "cve": ", ".join(DOTCMS_CVES),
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

    def _extract_version_from_json(self, body: str) -> Optional[str]:
        try:
            payload = json.loads(body)
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None

        # Common dotCMS /api/v1/appconfiguration shape: entity.config.releaseInfo.version
        candidates = [
            payload.get("entity", {}).get("config", {}).get("releaseInfo", {}).get("version")
            if isinstance(payload.get("entity"), dict)
            else None,
            payload.get("entity", {}).get("releaseInfo", {}).get("version")
            if isinstance(payload.get("entity"), dict)
            else None,
            payload.get("config", {}).get("releaseInfo", {}).get("version")
            if isinstance(payload.get("config"), dict)
            else None,
            payload.get("releaseInfo", {}).get("version")
            if isinstance(payload.get("releaseInfo"), dict)
            else None,
        ]
        for val in candidates:
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        paths = (
            "/api/v1/appconfiguration",
            "/api/v1/configuration/config",
            "/dotAdmin/",
            "/",
        )
        for path in paths:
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
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path.startswith("/api/"):
                json_ver = self._extract_version_from_json(body)
                if json_ver and parse_dotcms_version(json_ver):
                    evidence.append(f"dotCMS releaseInfo.version extracted passively from {path}: {json_ver}")
                    return json_ver, evidence

            combined = f"{headers_blob}\n{body}"
            if "dotcms" in combined.lower() or "dotadmin" in combined.lower():
                parsed = parse_dotcms_version(combined)
                if parsed:
                    ver_str = format_dotcms_version(parsed)
                    evidence.append(f"dotCMS version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"dotCMS indicators observed on {path} (exact version not disclosed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("dotcms_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied dotcms_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DOTCMS_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine dotCMS version.",
                "remediation": (
                    "Check installed dotCMS release and upgrade to mainline 26.11.09-01+ "
                    "or 25.07.10 LTS v28+."
                ),
                "evidence": evidence,
            }

        parsed = parse_dotcms_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DOTCMS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized dotCMS version format: '{raw_version}'.",
                "remediation": "Verify dotCMS release and upgrade to 26.11.09-01+ or 25.07.10 LTS v28+.",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves, max_cvss = is_dotcms_version_vulnerable(parsed)
        ver_display = format_dotcms_version(parsed)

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
                    f"dotCMS {ver_display} is affected by {len(matched_cves)} "
                    f"critical CVE(s): {', '.join(matched_cves)}."
                ),
                "remediation": (
                    f"Upgrade dotCMS to {fixed} or later immediately and review SAML, "
                    "WebDAV, push-publishing, and Velocity scripting configurations."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(DOTCMS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"dotCMS {ver_display} meets or exceeds the patched baseline ({fixed}).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="dotCMS 8-CVE Critical Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="dotcms_version", help="Override detected dotCMS version string")
    args = parser.parse_args()
    opts = {"dotcms_version": args.dotcms_version} if args.dotcms_version else {}
    print(DotCMSAuditPlugin(args.target, opts).run_audit())
