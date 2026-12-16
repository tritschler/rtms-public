#!/usr/bin/env python3
"""
RTMS Audit Plugin — XWiki Platform Multi-CVE Critical Compliance Audit
Target CVEs (4 Critical CVEs, CVSS v4.0: 9.2–9.3):
  - CVE-2026-149710 (CVSS v4.0: 9.2, Critical): Remote code execution in
    `Panels.EditTranslations` (>= 1.1RC2; patched in 16.10.18, 17.10.10, 18.4.1, 18.5.0RC1).
  - CVE-2026-152762 (CVSS v4.0: 9.3, Critical): Remote code execution in the
    Children macro (>= 16.10.6 on 16.10.x, >= 17.3.0 on 17.x/18.x; patched in
    16.10.18, 17.10.9, 18.4.1).
  - CVE-2026-152679 (CVSS v4.0: 9.3, Critical): Remote code execution in
    WikiManager pages (>= 5.3-milestone-2; patched in 16.10.18, 17.10.9, 18.4.0).
  - CVE-2026-151668 (CVSS v4.0: 9.3, Critical, optional extension): Remote code
    execution in XWiki Pro Macros Button macro (1.31.0 to < 1.31.3; patched in 1.31.3).

Strictly read-only passive version check via public XWiki REST root (`/rest/`,
`/xwiki/rest/`) or public HTML version metadata, or supplied version strings.
Does NOT interact with macros, WikiManager pages, or modify wiki state.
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


XWIKI_CORE_CVES: List[str] = [
    "CVE-2026-149710",
    "CVE-2026-152679",
    "CVE-2026-152762",
]
XWIKI_PRO_MACROS_CVES: List[str] = ["CVE-2026-151668"]
XWIKI_CVES: List[str] = XWIKI_CORE_CVES + XWIKI_PRO_MACROS_CVES

# Tuple format: (major, minor, patch, stage_rank, stage_num)
# stage_rank: 0=milestone, 1=alpha, 2=beta, 3=rc, 4=final
XWikiVersion = Tuple[int, int, int, int, int]
MIN_149710_VERSION: XWikiVersion = (1, 1, 0, 3, 2)    # 1.1RC2
MIN_152679_VERSION: XWikiVersion = (5, 3, 0, 0, 2)    # 5.3-milestone-2
MIN_152762_16_10: XWikiVersion = (16, 10, 6, 4, 0)    # 16.10.6
MIN_152762_17: XWikiVersion = (17, 3, 0, 4, 0)        # 17.3.0
MIN_17_BRANCH: XWikiVersion = (17, 0, 0, 3, 1)        # 17.0.0-rc-1
MIN_18_BRANCH: XWikiVersion = (18, 0, 0, 3, 1)        # 18.0.0-rc-1

FIXED_16_10: XWikiVersion = (16, 10, 18, 4, 0)        # fixes all 3 core CVEs
FIXED_17_10_NEW: XWikiVersion = (17, 10, 9, 4, 0)     # fixes 152679, 152762
FIXED_17_10: XWikiVersion = (17, 10, 10, 4, 0)        # fixes 149710
FIXED_18_4_0: XWikiVersion = (18, 4, 0, 4, 0)         # fixes 152679
FIXED_18_4: XWikiVersion = (18, 4, 1, 4, 0)           # fixes 149710, 152762
FIXED_18_5: XWikiVersion = (18, 5, 0, 3, 1)           # 18.5.0RC1

PRO_MACROS_MIN_AFFECTED: XWikiVersion = (1, 31, 0, 4, 0)
PRO_MACROS_FIXED: XWikiVersion = (1, 31, 3, 4, 0)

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
    Parse an XWiki Platform (or Pro Macros) version string into
    (major, minor, patch, stage_rank, stage_num).
    Examples:
      - '16.10.17' -> (16, 10, 17, 4, 0)
      - '18.5.0RC1' -> (18, 5, 0, 3, 1)
      - '18.5.0-rc-1' -> (18, 5, 0, 3, 1)
      - '5.3-milestone-2' -> (5, 3, 0, 0, 2)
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
        rf"XWiki(?:\s+(?:Platform|Enterprise|Standard|Pro\s+Macros))?[^0-9]{{0,20}}v?{ver_core}",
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


def _matches_cve_2026_149710(parsed: XWikiVersion) -> bool:
    if parsed < MIN_149710_VERSION or parsed >= FIXED_18_5:
        return False
    major, minor = parsed[0], parsed[1]
    if (major, minor) == (18, 4):
        return parsed < FIXED_18_4
    if (major, minor) == (17, 10):
        return parsed < FIXED_17_10
    if (major, minor) == (16, 10):
        return parsed < FIXED_16_10
    return True


def _matches_cve_2026_152762(parsed: XWikiVersion) -> bool:
    """Children macro RCE: 16.10.6..16.10.17, 17.3.0..17.10.8, 18.0.0-rc-1..18.4.0."""
    major, minor = parsed[0], parsed[1]
    if (major, minor) == (16, 10):
        return MIN_152762_16_10 <= parsed < FIXED_16_10
    if major == 17:
        return MIN_152762_17 <= parsed < FIXED_17_10_NEW
    if major == 18:
        return MIN_18_BRANCH <= parsed < FIXED_18_4
    return False


def _matches_cve_2026_152679(parsed: XWikiVersion) -> bool:
    """WikiManager pages RCE: 5.3-milestone-2..<16.10.18, 17.0.0-rc-1..<17.10.9, 18.0.0-rc-1..<18.4.0."""
    if parsed < MIN_152679_VERSION:
        return False
    major = parsed[0]
    if parsed < MIN_17_BRANCH:
        return parsed < FIXED_16_10
    if major == 17:
        return parsed < FIXED_17_10_NEW
    if major == 18:
        return parsed < FIXED_18_4_0
    return False


def is_pro_macros_version_vulnerable(parsed: XWikiVersion) -> Tuple[bool, str, str]:
    """Evaluate XWiki Pro Macros version against CVE-2026-151668 (1.31.0 to < 1.31.3)."""
    ver_str = format_xwiki_version(parsed)
    if PRO_MACROS_MIN_AFFECTED <= parsed < PRO_MACROS_FIXED:
        return (
            True,
            "1.31.3",
            f"XWiki Pro Macros {ver_str} is affected by CVE-2026-151668 (CVSS v4.0: 9.3; fixed in 1.31.3).",
        )
    return (
        False,
        "1.31.3",
        f"XWiki Pro Macros {ver_str} is outside the CVE-2026-151668 affected range (1.31.0 to < 1.31.3).",
    )


def evaluate_xwiki_version(parsed: XWikiVersion) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate a parsed XWiki Platform version against all covered core CVEs:
      - CVE-2026-149710 (CVSS 9.2)
      - CVE-2026-152679 (CVSS 9.3)
      - CVE-2026-152762 (CVSS 9.3)
    Returns (is_vulnerable, matched_cves, max_cvss, recommended_fixed_version, reason).
    """
    ver_str = format_xwiki_version(parsed)
    major, minor = parsed[0], parsed[1]

    matched: List[str] = []
    if _matches_cve_2026_149710(parsed):
        matched.append("CVE-2026-149710")
    if _matches_cve_2026_152679(parsed):
        matched.append("CVE-2026-152679")
    if _matches_cve_2026_152762(parsed):
        matched.append("CVE-2026-152762")

    if major >= 18:
        if (major, minor) == (18, 4):
            recommended = "18.4.1"
        elif parsed >= FIXED_18_5:
            recommended = "18.5.0RC1"
        else:
            recommended = "18.4.1 / 18.5.0RC1"
    elif major == 17:
        recommended = "17.10.10"
    elif (major, minor) == (16, 10):
        recommended = "16.10.18"
    else:
        recommended = "16.10.18" if parsed >= MIN_149710_VERSION else PATCHED_SUMMARY

    if matched:
        max_cvss = 9.3 if ("CVE-2026-152762" in matched or "CVE-2026-152679" in matched) else 9.2
        return (
            True,
            matched,
            max_cvss,
            recommended,
            (
                f"XWiki Platform {ver_str} is vulnerable to {', '.join(matched)} "
                f"(CVSS v4.0 up to {max_cvss}; upgrade to {recommended})."
            ),
        )

    return (
        False,
        [],
        0.0,
        recommended,
        f"XWiki Platform {ver_str} is compliant with all covered core advisories (patched baseline: {recommended}).",
    )


def is_xwiki_version_vulnerable(parsed: XWikiVersion) -> Tuple[bool, str, str]:
    """
    Backward-compatible wrapper returning (is_vulnerable, recommended_fixed_version, reason).
    """
    vuln, _matched, _cvss, fixed, reason = evaluate_xwiki_version(parsed)
    return vuln, fixed, reason


class XWikiAuditPlugin(BasePlugin):
    name = "xwiki_cve_2026_149710_audit"
    description = (
        "Passive version compliance check for XWiki Platform multi-CVE remote code execution "
        "advisories (CVE-2026-149710 / CVE-2026-152679 / CVE-2026-152762 / CVE-2026-151668, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.1.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "xwiki_cve_2026_149710_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(XWIKI_CVES),
            "version": "1.1.0",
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
        raw_pro_macros = self.options.get("pro_macros_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied xwiki_version option: {raw_version}")
        elif self.target and not raw_pro_macros:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        matched_cves: List[str] = []
        findings: List[str] = []
        remediations: List[str] = []
        max_cvss = 0.0
        detected_parts: List[str] = []
        fixed_parts: List[str] = []

        if raw_version:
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
            vuln, core_cves, core_cvss, fixed, reason = evaluate_xwiki_version(parsed)
            ver_display = format_xwiki_version(parsed)
            detected_parts.append(ver_display)
            fixed_parts.append(fixed)
            if vuln:
                matched_cves.extend(core_cves)
                max_cvss = max(max_cvss, core_cvss)
                findings.append(reason)
                remediations.append(f"Upgrade XWiki Platform to {fixed} (or apply the official upstream page/macro commits).")
            else:
                findings.append(reason)

        if raw_pro_macros:
            evidence.append(f"Using supplied pro_macros_version option: {raw_pro_macros}")
            parsed_pm = parse_xwiki_version(str(raw_pro_macros))
            if not parsed_pm:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(XWIKI_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized XWiki Pro Macros version format: '{raw_pro_macros}'.",
                    "remediation": "Upgrade XWiki Pro Macros to 1.31.3 or later.",
                    "evidence": evidence,
                }
            pm_vuln, pm_fixed, pm_reason = is_pro_macros_version_vulnerable(parsed_pm)
            pm_display = f"Pro Macros {format_xwiki_version(parsed_pm)}"
            detected_parts.append(pm_display)
            if pm_vuln:
                matched_cves.append("CVE-2026-151668")
                max_cvss = max(max_cvss, 9.3)
                fixed_parts.append(f"Pro Macros {pm_fixed}")
                findings.append(pm_reason)
                remediations.append("Upgrade XWiki Pro Macros extension to version 1.31.3 or later.")
            else:
                findings.append(pm_reason)

        if not raw_version and not raw_pro_macros:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(XWIKI_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine XWiki Platform version "
                    "(provide --version or --pro-macros-version from XWiki Administration)."
                ),
                "remediation": (
                    f"Upgrade XWiki Platform to a patched release ({PATCHED_SUMMARY}) "
                    "and XWiki Pro Macros (if installed) to 1.31.3+."
                ),
                "evidence": evidence,
            }

        if matched_cves:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": " / ".join(detected_parts),
                "fixed_version": " / ".join(dict.fromkeys(fixed_parts)),
                "finding": " ".join(findings),
                "remediation": " ".join(remediations),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(XWIKI_CVES),
            "severity": "NONE",
            "detected_version": " / ".join(detected_parts),
            "fixed_version": " / ".join(dict.fromkeys(fixed_parts)) if fixed_parts else PATCHED_SUMMARY,
            "finding": " ".join(findings),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="XWiki Platform Multi-CVE Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="xwiki_version", help="Override detected XWiki Platform version (e.g. 17.10.8)")
    parser.add_argument("--pro-macros-version", dest="pro_macros_version", help="Optional XWiki Pro Macros version (e.g. 1.31.2)")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.xwiki_version:
        opts["xwiki_version"] = args.xwiki_version
    if args.pro_macros_version:
        opts["pro_macros_version"] = args.pro_macros_version
    print(XWikiAuditPlugin(args.target, opts).run_audit())
