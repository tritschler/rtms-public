#!/usr/bin/env python3
"""
RTMS Audit Plugin — Question2Answer Password Recovery Compliance Audit
Target CVE:
  - CVE-2026-151064 (CVSS v4.0: 9.1, Critical): Weak password recovery
    vulnerability in Question2Answer through 1.8.8 affecting account recovery
    token handling.

Context & Relevance:
  Question2Answer (Q2A) is a widely deployed open-source PHP/MySQL Q&A web
  application used on public support portals and internal knowledge bases.
  Public Q2A front-ends frequently expose static asset version query parameters
  or metadata, enabling reliable non-intrusive patch compliance auditing.

Affected & Patched Versions:
  - Affected: Question2Answer <= 1.8.8 (through 1.8.8).
  - Patched: Releases newer than 1.8.8 (1.8.9+ or official upstream security patch).

Strictly read-only passive version check via supplied version string, read-only
local installation metadata (`qa-include/qa-base.php`, `VERSION.txt`), or passive
HTTP/HTTPS GET inspection of public home page HTML/static asset tags. Does NOT
access password recovery endpoints, submit forms, or modify server state.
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


Q2A_CVES: List[str] = ["CVE-2026-151064"]
MAX_AFFECTED_VERSION: Tuple[int, int, int] = (1, 8, 8)
DEFAULT_FIXED_VERSION: Tuple[int, int, int] = (1, 8, 9)
DEFAULT_FIXED_VERSION_STR = "1.8.9"


def format_q2a_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def parse_q2a_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Question2Answer version string into (major, minor, patch).
    Examples:
      - '1.8.8' -> (1, 8, 8)
      - 'v1.8.9' -> (1, 8, 9)
      - "define('QA_VERSION', '1.8.8');" -> (1, 8, 8)
      - 'qa-content/qa-global.js?1.8.8' -> (1, 8, 8)
      - 'qa-styles.css?1.8.7' -> (1, 8, 7)
      - 'Question2Answer 1.8.6' -> (1, 8, 6)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"define\s*\(\s*['\"]QA_VERSION['\"]\s*,\s*['\"]v?(\d+)\.(\d+)(?:\.(\d+))?['\"]\s*\)",
        r"qa-(?:global|page|question|ask|styles)\.(?:js|css)\?v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"Question2Answer[^0-9]{0,25}v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"['\"]?qa_version['\"]?\s*[:=]\s*['\"]?v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3) or 0)
            if 1 <= major <= 10:
                return (major, minor, patch)
    return None


def is_q2a_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate a Question2Answer version tuple against CVE-2026-151064 (<= 1.8.8).
    Returns (is_vulnerable, fixed_version_str, reason).
    """
    ver_str = format_q2a_version(version)
    threshold = fixed_override if fixed_override else DEFAULT_FIXED_VERSION
    fixed_str = format_q2a_version(threshold)

    if version < threshold:
        return (
            True,
            fixed_str,
            (
                f"Question2Answer {ver_str} is at or below the affected release range "
                f"(<= 1.8.8, < {fixed_str}) for CVE-2026-151064 (CVSS v4.0: 9.1, "
                "weak password recovery token handling)."
            ),
        )

    return (
        False,
        fixed_str,
        (
            f"Question2Answer {ver_str} is at or above the patched baseline ({fixed_str}) "
            "for CVE-2026-151064."
        ),
    )


class Question2AnswerAuditPlugin(BasePlugin):
    name = "question2answer_cve_2026_151064_audit"
    description = (
        "Passive version compliance check for Question2Answer weak password recovery "
        "vulnerability (CVE-2026-151064, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "question2answer_cve_2026_151064_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-151064",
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
        """Read-only inspection of Question2Answer local installation files."""
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            os.path.join("qa-include", "qa-base.php"),
            "VERSION.txt",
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
            parsed = parse_q2a_version(content)
            if parsed:
                ver_str = format_q2a_version(parsed)
                evidence.append(f"Passively extracted Question2Answer version from {rel_path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively extract Question2Answer version from public HTML pages and asset tags."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/index.php", "/questions"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,*/*"},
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

            body_lower = body.lower()
            if "question2answer" in body_lower or "qa-content/" in body_lower or "qa-styles.css" in body_lower:
                parsed = parse_q2a_version(body)
                if parsed:
                    ver_str = format_q2a_version(parsed)
                    evidence.append(f"Passively extracted Question2Answer version from {url}: {ver_str}")
                    return ver_str, evidence
                evidence.append(
                    f"Question2Answer fingerprint observed at {url}, but version string not exposed."
                )
        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = (
            self.options.get("question2answer_version")
            or self.options.get("q2a_version")
            or self.options.get("version")
        )
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied question2answer_version option: {raw_version}")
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
                "cve": list(Q2A_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Question2Answer version "
                    "(provide --version from Q2A Admin Stats or --project-dir pointing to the Q2A directory)."
                ),
                "remediation": (
                    f"Upgrade Question2Answer beyond 1.8.8 ({DEFAULT_FIXED_VERSION_STR}+ or apply "
                    "the official upstream password recovery security fix)."
                ),
                "evidence": evidence,
            }

        parsed = parse_q2a_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(Q2A_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Question2Answer version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade Question2Answer to {DEFAULT_FIXED_VERSION_STR}+ or apply the upstream security fix."
                ),
                "evidence": evidence,
            }

        fixed_override = None
        if self.options.get("fixed_version"):
            fixed_override = parse_q2a_version(str(self.options["fixed_version"]))

        vuln, fixed, reason = is_q2a_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = format_q2a_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(Q2A_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Question2Answer to {fixed} or later (or apply the official upstream "
                    "patch addressing CVE-2026-151064) and review password reset token lifecycle."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(Q2A_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Question2Answer CVE-2026-151064 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local Question2Answer directory"
    )
    parser.add_argument(
        "--version", dest="question2answer_version", help="Override detected Q2A version (e.g. 1.8.8)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Question2Answer installation directory",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.question2answer_version:
        opts["question2answer_version"] = args.question2answer_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(Question2AnswerAuditPlugin(args.target, opts).run_audit())
