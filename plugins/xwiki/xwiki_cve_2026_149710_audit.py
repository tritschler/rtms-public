#!/usr/bin/env python3
"""
RTMS Audit Plugin — XWiki Platform Panels.EditTranslations RCE Compliance Audit
Target CVE:
  - CVE-2026-149710 (CVSS v4.0: 9.2, Critical): Remote code execution vulnerability
    in the `Panels.EditTranslations` page of XWiki Platform allowing an
    unauthenticated guest to execute code on instances where multilanguage support
    is enabled and the affected panel is displayed.

Context & Relevance:
  XWiki Platform is a widely deployed open-source enterprise wiki and knowledge
  management server. Because XWiki instances often host internal documentation,
  public portals, and collaborative workspaces across multiple languages, verifying
  whether deployed servers run a patched release is a high-priority defensive check.

Affected & Patched Versions:
  - Present since XWiki Platform 1.1RC2.
  - Patched in:
      * 16.10.x LTS: 16.10.18+
      * 17.10.x LTS: 17.10.10+
      * 18.4.x: 18.4.1+
      * 18.5.x+: 18.5.0RC1+

Strictly read-only passive version check via public XWiki REST root (`/rest/`,
`/xwiki/rest/`) or public HTML version metadata, or supplied version string.
Does NOT interact with `Panels.EditTranslations`, submit forms, or modify state.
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


XWIKI_CVES: List[str] = ["CVE-2026-149710"]

# Tuple format: (major, minor, patch, stage_rank, stage_num)
# stage_rank: 0=milestone, 1=alpha, 2=beta, 3=rc, 4=final
XWikiVersion = Tuple[int, int, int, int, int]
MIN_AFFECTED_VERSION: XWikiVersion = (1, 1, 0, 3, 2)  # 1.1RC2
FIXED_16_10: XWikiVersion = (16, 10, 18, 4, 0)
FIXED_17_10: XWikiVersion = (17, 10, 10, 4, 0)
FIXED_18_4: XWikiVersion = (18, 4, 1, 4, 0)
FIXED_18_5: XWikiVersion = (18, 5, 0, 3, 1)  # 18.5.0RC1
PATCHED_SUMMARY = "16.10.18 / 17.10.10 / 18.4.1 / 18.5.0RC1"


def _parse_stage(stage_label: Optional[str], stage_num: Optional[str]) -> Tuple[int, int]:
    if not stage_label:
        return (4, 0)
    lbl = stage_label.lower()
    num = int(stage_num) if stage_num else 0
    if lbl in ("m", "milestone"):
        return (0, num)
    if lbl in ("a", "alpha"):
        return (1, num)
    if lbl in ("b", "beta"):
        return (2, num)
    if lbl == "rc":
        return (3, num)
    return (4, 0)


def format_xwiki_version(parsed: XWikiVersion) -> str:
    major, minor, patch, stage_rank, stage_num = parsed
    base = f"{major}.{minor}.{patch}"
    if stage_rank == 4:
        return base
    stage_names = {0: "M", 1: "alpha", 2: "beta", 3: "RC"}
    suffix = stage_names.get(stage_rank, "")
    return f"{base}{suffix}{stage_num}" if stage_num else f"{base}{suffix}"


def parse_xwiki_version(text: str) -> Optional[XWikiVersion]:
    """
    Parse an XWiki Platform version string into (major, minor, patch, stage_rank, stage_num).
    Examples:
      - '16.10.17' -> (16, 10, 17, 4, 0)
      - '18.5.0RC1' -> (18, 5, 0, 3, 1)
      - '18.5.0-rc-1' -> (18, 5, 0, 3, 1)
      - '1.1RC2' -> (1, 1, 0, 3, 2)
      - '<version>17.10.9</version>' -> (17, 10, 9, 4, 0)
      - 'XWiki Enterprise 16.10.18' -> (16, 10, 18, 4, 0)
    """
    if not text:
        return None

    clean = text.strip()
    ver_core = r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-._]?(rc|milestone|m|alpha|beta)[-._]?(\d+))?"
    patterns = [
        rf"<version>\s*v?{ver_core}\s*</version>",
        rf'"version"\s*:\s*"v?{ver_core}"',
        rf"XWiki(?:\s+(?:Platform|Enterprise|Standard))?[^0-9]{{0,20}}v?{ver_core}",
        rf"cache-version=v?{ver_core}",
        rf"^\s*v?{ver_core}\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3) or 0)
            stage_rank, stage_num = _parse_stage(m.group(4), m.group(5))
            return (major, minor, patch, stage_rank, stage_num)
    return None


def is_xwiki_version_vulnerable(parsed: XWikiVersion) -> Tuple[bool, str, str]:
    """
    Evaluate a parsed XWiki Platform version against CVE-2026-149710.
    Returns (is_vulnerable, recommended_fixed_version, reason).
    """
    ver_str = format_xwiki_version(parsed)
    major, minor = parsed[0], parsed[1]

    if parsed < MIN_AFFECTED_VERSION:
        return (
            False,
            PATCHED_SUMMARY,
            f"XWiki Platform {ver_str} precedes 1.1RC2 (outside CVE-2026-149710 range).",
        )

    if parsed >= FIXED_18_5:
        return (
            False,
            "18.5.0RC1",
            f"XWiki Platform {ver_str} is at or above patched version 18.5.0RC1.",
        )

    if (major, minor) == (18, 4):
        if parsed >= FIXED_18_4:
            return (False, "18.4.1", f"XWiki Platform {ver_str} is at or above patched version 18.4.1.")
        return (
            True,
            "18.4.1",
            f"XWiki Platform {ver_str} is below patched release 18.4.1 for CVE-2026-149710 (CVSS v4.0: 9.2).",
        )

    if (major, minor) == (17, 10):
        if parsed >= FIXED_17_10:
            return (False, "17.10.10", f"XWiki Platform {ver_str} is at or above patched LTS version 17.10.10.")
        return (
            True,
            "17.10.10",
            f"XWiki Platform {ver_str} is below patched LTS release 17.10.10 for CVE-2026-149710 (CVSS v4.0: 9.2).",
        )

    if (major, minor) == (16, 10):
        if parsed >= FIXED_16_10:
            return (False, "16.10.18", f"XWiki Platform {ver_str} is at or above patched LTS version 16.10.18.")
        return (
            True,
            "16.10.18",
            f"XWiki Platform {ver_str} is below patched LTS release 16.10.18 for CVE-2026-149710 (CVSS v4.0: 9.2).",
        )

    if major >= 18:
        recommended = "18.4.1 / 18.5.0RC1"
    elif major == 17:
        recommended = "17.10.10"
    else:
        recommended = "16.10.18"

    return (
        True,
        recommended,
        (
            f"XWiki Platform {ver_str} is within the affected range (>= 1.1RC2) for "
            f"CVE-2026-149710 (CVSS v4.0: 9.2; patched in {PATCHED_SUMMARY})."
        ),
    )


class XWikiAuditPlugin(BasePlugin):
    name = "xwiki_cve_2026_149710_audit"
    description = (
        "Passive version compliance check for XWiki Platform Panels.EditTranslations "
        "remote code execution vulnerability (CVE-2026-149710, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "xwiki_cve_2026_149710_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-149710",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8080))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively extract XWiki Platform version from REST root or public HTML metadata."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        probe_paths = [
            "/xwiki/rest/",
            "/rest/",
            "/xwiki/bin/view/Main/",
            "/bin/view/Main/",
            "/",
        ]
        for path in probe_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "application/json,application/xml,text/html,*/*"},
                method="GET",
            )
            body = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    body = e.read(65536).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            if "xwiki" in body.lower():
                parsed = parse_xwiki_version(body)
                if parsed:
                    ver = format_xwiki_version(parsed)
                    evidence.append(f"Passively extracted XWiki Platform version from {url}: {ver}")
                    return ver, evidence
                evidence.append(f"XWiki fingerprint observed at {url}, but version string not exposed.")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("xwiki_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied xwiki_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(XWIKI_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine XWiki Platform version "
                    "(provide --version from XWiki Administration or package inventory)."
                ),
                "remediation": (
                    f"Upgrade XWiki Platform to a patched release ({PATCHED_SUMMARY}) or apply "
                    "the official Panels.EditTranslations fix described in the XWiki advisory."
                ),
                "evidence": evidence,
            }

        parsed = parse_xwiki_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(XWIKI_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized XWiki Platform version format: '{raw_version}'.",
                "remediation": f"Upgrade XWiki Platform to {PATCHED_SUMMARY}.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_xwiki_version_vulnerable(parsed)
        ver_display = format_xwiki_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(XWIKI_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{reason} Note: operational exposure requires multilanguage mode enabled "
                    "and the Panels.EditTranslations panel displayed."
                ),
                "remediation": (
                    f"Upgrade XWiki Platform to {fixed} (or apply the upstream commit to "
                    "Panels.EditTranslations once XWIKI-24420 is present)."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(XWIKI_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="XWiki Platform CVE-2026-149710 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="xwiki_version", help="Override detected XWiki version (e.g. 17.10.9)")
    args = parser.parse_args()
    opts = {"xwiki_version": args.xwiki_version} if args.xwiki_version else {}
    print(XWikiAuditPlugin(args.target, opts).run_audit())
