#!/usr/bin/env python3
"""
RTMS Audit Plugin — Python certifi Root Certificate Store Compliance Audit
Target CVE:
  - CVE-2026-144304 (CVSS v4.0: 9.1, Critical): Python certifi root certificate store
    versions from 2019.03.09 to < 2026.10.18 included emSign root certificates with
    intermediates revoked after key compromise.

Affected Versions:
  - certifi >= 2019.03.09 and < 2026.10.18 (Fixed in 2026.10.18+)

Strictly read-only passive compliance check via supplied certifi version string,
read-only local dependency manifest inspection (requirements.txt, pyproject.toml,
uv.lock, poetry.lock), or local installed Python certifi package metadata.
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


CERTIFI_CVES: List[str] = ["CVE-2026-144304"]
MIN_AFFECTED_VERSION: Tuple[int, int, int] = (2019, 3, 9)
FIXED_VERSION: Tuple[int, int, int] = (2026, 10, 18)
FIXED_VERSION_STR = "2026.10.18"


def parse_certifi_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Python certifi CalVer version string into (year, month, day).
    Examples:
      - '2026.10.18' -> (2026, 10, 18)
      - '2025.8.3' -> (2025, 8, 3)
      - 'certifi==2019.03.09' -> (2019, 3, 9)
      - 'certifi 2026.02.25' -> (2026, 2, 25)
    """
    if not text:
        return None

    patterns = [
        r'\bcertifi\s*(?:==|>=|<=|~=|!=|:|\s)\s*["\']?v?(20\d{2})\.(\d{1,2})\.(\d{1,2})\b',
        r'name\s*=\s*["\']certifi["\']\s*[\r\n]+\s*version\s*=\s*["\'](20\d{2})\.(\d{1,2})\.(\d{1,2})["\']',
        r"^\s*v?(20\d{2})\.(\d{1,2})\.(\d{1,2})\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if 1 <= mo <= 12 and 1 <= d <= 31:
                return (y, mo, d)
    return None


def format_certifi_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]:02d}.{version[2]:02d}"


def is_certifi_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-144304:
      - 2019.03.09 <= v < 2026.10.18: Vulnerable (fixed in 2026.10.18)
    """
    ver_str = format_certifi_version(version)
    if MIN_AFFECTED_VERSION <= version < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"Python certifi {ver_str} is in the affected range 2019.03.09 to < 2026.10.18 "
                f"and retains revoked emSign root certificates (CVE-2026-144304)."
            ),
        )
    return (
        False,
        FIXED_VERSION_STR,
        f"Python certifi {ver_str} is compliant against CVE-2026-144304 (fixed in {FIXED_VERSION_STR}).",
    )


class PythonCertifiAuditPlugin(BasePlugin):
    name = "python_certifi_cve_2026_144304_audit"
    description = (
        "Passive version compliance check for Python certifi root CA store containing "
        "revoked emSign certificates (CVE-2026-144304, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "python_certifi_cve_2026_144304_audit",
            "description": (
                "Passive version compliance check for Python certifi root CA store containing "
                "revoked emSign certificates (CVE-2026-144304, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-144304",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _scan_manifest_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "requirements.txt",
            "requirements-dev.txt",
            "pyproject.toml",
            "uv.lock",
            "poetry.lock",
        )
        for fname in candidate_files:
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(524288)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {fname}: {e}")
                continue
            parsed = parse_certifi_version(content)
            if parsed:
                ver_str = format_certifi_version(parsed)
                evidence.append(f"Detected certifi {ver_str} in {fname}")
                return ver_str, evidence
        return None, evidence

    def _probe_local_certifi(self) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        host = self.target.strip().lower()
        if host not in ("localhost", "127.0.0.1", "::1"):
            return None, evidence
        try:
            import certifi  # type: ignore

            ver = getattr(certifi, "__version__", "")
            if ver:
                evidence.append(f"Local installed Python certifi.__version__: {ver}")
                return str(ver), evidence
        except Exception as e:
            evidence.append(f"Local Python certifi inspection unavailable: {e}")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("certifi_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied certifi_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_manifest_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, local_ev = self._probe_local_certifi()
            evidence.extend(local_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(CERTIFI_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Python certifi version (provide --version "
                    "from `pip show certifi` or --project-dir containing dependency manifests)."
                ),
                "remediation": f"Upgrade Python certifi package to version {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }

        parsed = parse_certifi_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(CERTIFI_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized certifi version format: '{raw_version}'.",
                "remediation": f"Upgrade Python certifi package to version {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_certifi_version_vulnerable(parsed)
        ver_display = format_certifi_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(CERTIFI_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade certifi to version {fixed} or later (`pip install -U certifi`).",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(CERTIFI_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Python certifi CVE-2026-144304 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target hostname ('localhost') or local project directory")
    parser.add_argument("--version", dest="certifi_version", help="Override detected certifi version (e.g. 2026.02.25)")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with Python dependency files")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.certifi_version:
        opts["certifi_version"] = args.certifi_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PythonCertifiAuditPlugin(args.target, opts).run_audit())
