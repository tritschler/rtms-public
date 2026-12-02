#!/usr/bin/env python3
"""
RTMS Audit Plugin — Google Gemini CLI & run-gemini-cli GitHub Action Compliance Audit
Target CVE:
  - CVE-2026-85259 (CVSS v4.0: 10.0, Critical): Code injection vulnerability in
    automated triage workflows in Google Gemini CLI and run-gemini-cli GitHub
    Action versions prior to 2026-05-12 on GitHub Actions.

Affected Versions:
  - Google Gemini CLI / run-gemini-cli GitHub Action prior to 2026-05-12
  - Fixed in: 2026-05-12 or later

Strictly read-only passive compliance verification via supplied version/revision
date or read-only inspection of local .github/workflows/*.yml files.
"""

import argparse
import os
import re
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


GEMINI_CLI_CVES: List[str] = ["CVE-2026-85259"]
MIN_PATCHED_DATE: Tuple[int, int, int] = (2026, 5, 12)
MIN_PATCHED_DATE_STR = "2026-05-12"


def parse_gemini_cli_date(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a release/revision date (YYYY-MM-DD, YYYY.MM.DD, or YYYYMMDD) from a
    Google Gemini CLI or run-gemini-cli version/tag string.
    Examples:
      - '2026-05-11' -> (2026, 5, 11)
      - 'run-gemini-cli@2026-05-12' -> (2026, 5, 12)
      - '0.1.0-nightly.20260501' -> (2026, 5, 1)
    """
    if not text:
        return None
    s = text.strip()
    m_sep = re.search(r"\b(20\d{2})[.\-](\d{2})[.\-](\d{2})\b", s)
    if m_sep:
        y, mo, d = int(m_sep.group(1)), int(m_sep.group(2)), int(m_sep.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return (y, mo, d)

    m_compact = re.search(r"(?:^|[^0-9])(20\d{2})(\d{2})(\d{2})(?:[^0-9]|$)", s)
    if m_compact:
        y, mo, d = int(m_compact.group(1)), int(m_compact.group(2)), int(m_compact.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return (y, mo, d)

    return None


def is_gemini_cli_date_vulnerable(rev_date: Tuple[int, int, int]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_date) for CVE-2026-85259 (< 2026-05-12).
    """
    if rev_date < MIN_PATCHED_DATE:
        return True, MIN_PATCHED_DATE_STR
    return False, MIN_PATCHED_DATE_STR


def inspect_workflow_text(content: str) -> List[Dict[str, str]]:
    """
    Passively scan GitHub Actions workflow YAML text for references to
    google-github-actions/run-gemini-cli (or gemini-cli) and return matched refs.
    """
    findings: List[Dict[str, str]] = []
    if not content:
        return findings

    for m in re.finditer(
        r"uses\s*:\s*['\"]?([A-Za-z0-9_.\-]+/run-gemini-cli)@([^\s#'\"]+)['\"]?",
        content,
        re.IGNORECASE,
    ):
        findings.append({"action": m.group(1), "ref": m.group(2)})
    return findings


class GoogleGeminiCliAuditPlugin(BasePlugin):
    name = "google_gemini_cli_cve_2026_85259_audit"
    description = (
        "Passive revision-date and GitHub Actions workflow compliance audit for Google Gemini CLI "
        "and run-gemini-cli GitHub Action (CVE-2026-85259, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "google_gemini_cli_cve_2026_85259_audit",
            "description": (
                "Passive revision-date and GitHub Actions workflow compliance audit for Google Gemini CLI "
                "and run-gemini-cli GitHub Action (CVE-2026-85259, CVSS 10.0)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-85259",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _scan_local_workflows(self, repo_path: str) -> Tuple[List[Dict[str, str]], List[str]]:
        matches: List[Dict[str, str]] = []
        evidence: List[str] = []
        wf_dir = os.path.join(repo_path, ".github", "workflows")
        if not os.path.isdir(wf_dir):
            if os.path.isdir(repo_path):
                wf_dir = repo_path
            else:
                return matches, evidence

        try:
            for fname in sorted(os.listdir(wf_dir)):
                if not fname.endswith((".yml", ".yaml")):
                    continue
                fpath = os.path.join(wf_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read(131072)
                for item in inspect_workflow_text(text):
                    item["file"] = fname
                    matches.append(item)
                    evidence.append(f"Found {item['action']}@{item['ref']} in {fname}")
        except Exception as e:
            evidence.append(f"Read-only workflow scan error in {wf_dir}: {e}")
        return matches, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("revision_date") or self.options.get("version")
        workflow_dir = self.options.get("workflow_dir")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied version/revision date: {raw_version}")
            parsed = parse_gemini_cli_date(str(raw_version))
            if not parsed:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(GEMINI_CLI_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized Google Gemini CLI / run-gemini-cli date format: '{raw_version}'.",
                    "remediation": f"Update Google Gemini CLI and run-gemini-cli GitHub Action workflows to revision {MIN_PATCHED_DATE_STR} or later.",
                    "evidence": evidence,
                }

            vuln, fixed = is_gemini_cli_date_vulnerable(parsed)
            ver_display = f"{parsed[0]:04d}-{parsed[1]:02d}-{parsed[2]:02d}"
            if vuln:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Vulnerable",
                    "cve": list(GEMINI_CLI_CVES),
                    "severity": "CRITICAL",
                    "cvss": 10.0,
                    "detected_version": ver_display,
                    "fixed_version": fixed,
                    "finding": (
                        f"Google Gemini CLI / run-gemini-cli revision {ver_display} predates {fixed} "
                        f"and is affected by CVE-2026-85259 (automated triage workflow code injection)."
                    ),
                    "remediation": f"Upgrade Google Gemini CLI and run-gemini-cli GitHub Action to {fixed} or later immediately.",
                    "evidence": evidence,
                }
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "OK",
                "cve": list(GEMINI_CLI_CVES),
                "severity": "NONE",
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": f"Google Gemini CLI / run-gemini-cli revision {ver_display} is at or above patched date {fixed}.",
                "remediation": "No action required.",
                "evidence": evidence,
            }

        scan_path = workflow_dir or (self.target if os.path.isdir(self.target) else "")
        if scan_path:
            matches, scan_ev = self._scan_local_workflows(scan_path)
            evidence.extend(scan_ev)
            if not matches:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "OK",
                    "cve": list(GEMINI_CLI_CVES),
                    "severity": "NONE",
                    "finding": "No run-gemini-cli GitHub Action references found in scanned workflow files.",
                    "remediation": "No action required.",
                    "evidence": evidence,
                }

            vuln_refs: List[str] = []
            unverified_refs: List[str] = []
            for m in matches:
                ref = m["ref"]
                ref_date = parse_gemini_cli_date(ref)
                if ref_date is not None:
                    is_v, _ = is_gemini_cli_date_vulnerable(ref_date)
                    if is_v:
                        vuln_refs.append(f"{m['file']}:{m['action']}@{ref}")
                else:
                    unverified_refs.append(f"{m['file']}:{m['action']}@{ref}")

            if vuln_refs:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Vulnerable",
                    "cve": list(GEMINI_CLI_CVES),
                    "severity": "CRITICAL",
                    "cvss": 10.0,
                    "fixed_version": MIN_PATCHED_DATE_STR,
                    "finding": f"Workflow references run-gemini-cli revision prior to {MIN_PATCHED_DATE_STR}: {', '.join(vuln_refs)}.",
                    "remediation": f"Pin run-gemini-cli workflows to a release or commit from {MIN_PATCHED_DATE_STR} or later.",
                    "evidence": evidence,
                }

            if unverified_refs:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(GEMINI_CLI_CVES),
                    "severity": "INFO",
                    "finding": (
                        f"Found run-gemini-cli workflow reference(s) without an embedded release date "
                        f"({', '.join(unverified_refs)}); verify release date is >= {MIN_PATCHED_DATE_STR}."
                    ),
                    "remediation": f"Pin run-gemini-cli workflows to a verified commit/release >= {MIN_PATCHED_DATE_STR}.",
                    "evidence": evidence,
                }

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "OK",
                "cve": list(GEMINI_CLI_CVES),
                "severity": "NONE",
                "fixed_version": MIN_PATCHED_DATE_STR,
                "finding": f"All detected run-gemini-cli workflow revisions are at or above {MIN_PATCHED_DATE_STR}.",
                "remediation": "No action required.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "Inconclusive",
            "cve": list(GEMINI_CLI_CVES),
            "severity": "INFO",
            "finding": (
                "No Google Gemini CLI revision date or local repository workflow directory supplied "
                "(pass --version YYYY-MM-DD or point --target to a local repository path)."
            ),
            "remediation": f"Update Google Gemini CLI and run-gemini-cli GitHub Action to {MIN_PATCHED_DATE_STR} or later.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Google Gemini CLI & run-gemini-cli CVE-2026-85259 Passive Audit")
    parser.add_argument("--target", required=True, help="Target repository identifier or local repo directory path")
    parser.add_argument("--version", dest="revision_date", help="Release/revision date (YYYY-MM-DD or YYYYMMDD)")
    parser.add_argument("--workflow-dir", dest="workflow_dir", help="Optional local path containing GitHub Actions YAML files")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.revision_date:
        opts["revision_date"] = args.revision_date
    if args.workflow_dir:
        opts["workflow_dir"] = args.workflow_dir
    print(GoogleGeminiCliAuditPlugin(args.target, opts).run_audit())
