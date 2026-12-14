#!/usr/bin/env python3
"""
RTMS Audit Plugin — YurunHttp Multi-CVE TLS Certificate Validation Compliance Audit
Target CVEs (2 Critical CVEs, CVSS v4.0: 9.1):
  - CVE-2026-151181 (CVSS v4.0: 9.1, Critical): Improper certificate validation in
    YurunHttp (`yurunsoft/yurun-http`) before 5.2.0 because `HttpRequest::$isVerifyCA`
    defaults to `false`, disabling TLS certificate verification by default.
  - CVE-2026-151184 (CVSS v4.0: 9.1, Critical): Improper certificate validation in
    the YurunHttp Swoole handler before 5.1.1 that skips TLS certificate verification
    for HTTP/2 connections even when `isVerifyCA` is enabled.

Fixed Versions:
  - 5.1.1+ addresses CVE-2026-151184 (Swoole HTTP/2 TLS verification).
  - 5.2.0+ addresses both CVE-2026-151181 and CVE-2026-151184.

Strictly read-only passive compliance check via supplied version string or
read-only local PHP Composer dependency manifest inspection (`composer.lock`,
`vendor/composer/installed.json`, `composer.json`).
Does NOT execute php/composer, initiate outbound TLS connections, or modify files.
"""

import argparse
import json
import os
import re
from typing import Dict, List, Optional, Tuple, Union

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


YURUNHTTP_DEFAULT_CA_CVE = "CVE-2026-151181"
YURUNHTTP_SWOOLE_H2_CVE = "CVE-2026-151184"
YURUNHTTP_ALL_CVES: List[str] = [YURUNHTTP_DEFAULT_CA_CVE, YURUNHTTP_SWOOLE_H2_CVE]
COMPOSER_PKG_NAME = "yurunsoft/yurun-http"

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_SWOOLE_H2: SemVer = (5, 1, 1, ())
FIXED_ALL: SemVer = (5, 2, 0, ())

SEMVER_RE = re.compile(
    r"v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?"
)


def parse_semver(text: str) -> Optional[SemVer]:
    """
    Parse a SemVer / Composer version string into (major, minor, patch, prerelease_tuple).
    Examples:
      - '5.1.0' -> (5, 1, 0, ())
      - 'v5.1.1' -> (5, 1, 1, ())
      - '^5.1' -> (5, 1, 0, ())
      - '5.2.0-rc.1' -> (5, 2, 0, ('rc', 1))
    """
    if not text:
        return None
    m = SEMVER_RE.search(text.strip())
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3) or 0)
    pre_raw = m.group(4)
    if not pre_raw:
        return (major, minor, patch, ())
    pre_parts: List[Union[int, str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            pre_parts.append(int(ident))
        else:
            pre_parts.append(ident.lower())
    return (major, minor, patch, tuple(pre_parts))


def format_semver(ver: SemVer) -> str:
    base = f"{ver[0]}.{ver[1]}.{ver[2]}"
    if not ver[3]:
        return base
    return f"{base}-{'.'.join(str(p) for p in ver[3])}"


def compare_semver(a: SemVer, b: SemVer) -> int:
    """
    Compare two SemVer tuples according to SemVer 2.0.0 precedence rules.
    Returns -1 if a < b, 0 if a == b, 1 if a > b.
    """
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    pre_a, pre_b = a[3], b[3]
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for part_a, part_b in zip(pre_a, pre_b):
        if part_a == part_b:
            continue
        is_int_a = isinstance(part_a, int)
        is_int_b = isinstance(part_b, int)
        if is_int_a and is_int_b:
            return -1 if part_a < part_b else 1
        if is_int_a != is_int_b:
            return -1 if is_int_a else 1
        return -1 if str(part_a) < str(part_b) else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


def evaluate_yurunhttp_version(version: SemVer) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate a parsed YurunHttp version against CVE-2026-151181 (< 5.2.0)
    and CVE-2026-151184 (< 5.1.1).
    Returns (is_vulnerable, matched_cves, fixed_version_str, reason).
    """
    ver_str = format_semver(version)
    matched: List[str] = []

    if compare_semver(version, FIXED_ALL) < 0:
        matched.append(YURUNHTTP_DEFAULT_CA_CVE)
    if compare_semver(version, FIXED_SWOOLE_H2) < 0:
        matched.append(YURUNHTTP_SWOOLE_H2_CVE)

    if len(matched) == 2:
        return (
            True,
            matched,
            "5.2.0",
            (
                f"YurunHttp {ver_str} is below 5.1.1 and 5.2.0, making it vulnerable to both "
                f"{YURUNHTTP_DEFAULT_CA_CVE} (default disabled TLS verification, < 5.2.0) and "
                f"{YURUNHTTP_SWOOLE_H2_CVE} (Swoole HTTP/2 TLS verification bypass, < 5.1.1)."
            ),
        )
    if matched == [YURUNHTTP_DEFAULT_CA_CVE]:
        return (
            True,
            matched,
            "5.2.0",
            (
                f"YurunHttp {ver_str} is below 5.2.0 and remains vulnerable to "
                f"{YURUNHTTP_DEFAULT_CA_CVE} (default disabled TLS verification; "
                f"{YURUNHTTP_SWOOLE_H2_CVE} was addressed in 5.1.1)."
            ),
        )

    return (
        False,
        [],
        "5.2.0",
        (
            f"YurunHttp {ver_str} is at or above 5.2.0 and is not affected by "
            f"{YURUNHTTP_DEFAULT_CA_CVE} or {YURUNHTTP_SWOOLE_H2_CVE}."
        ),
    )


def extract_yurunhttp_version_from_text(content: str) -> Optional[SemVer]:
    """
    Passively extract `yurunsoft/yurun-http` version from Composer JSON manifests
    (`composer.lock`, `vendor/composer/installed.json`, `composer.json`) or lockfile text.
    """
    if not content:
        return None

    clean = content.strip()

    # 1. Try JSON manifest / lockfile parsing first
    try:
        data = json.loads(clean)
        # Composer v1 installed.json is a top-level list of package objects
        if isinstance(data, list):
            for pkg in data:
                if (
                    isinstance(pkg, dict)
                    and str(pkg.get("name", "")).strip().lower() == COMPOSER_PKG_NAME
                    and isinstance(pkg.get("version"), str)
                ):
                    parsed = parse_semver(pkg["version"])
                    if parsed:
                        return parsed
        elif isinstance(data, dict):
            # composer.lock or Composer v2 installed.json
            for section in ("packages", "packages-dev"):
                entries = data.get(section)
                if isinstance(entries, list):
                    for pkg in entries:
                        if (
                            isinstance(pkg, dict)
                            and str(pkg.get("name", "")).strip().lower() == COMPOSER_PKG_NAME
                            and isinstance(pkg.get("version"), str)
                        ):
                            parsed = parse_semver(pkg["version"])
                            if parsed:
                                return parsed
            # composer.json require / require-dev
            for section in ("require", "require-dev"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for k, v in deps.items():
                        if str(k).strip().lower() == COMPOSER_PKG_NAME and isinstance(v, str):
                            parsed = parse_semver(v)
                            if parsed:
                                return parsed
            # Package's own composer.json
            if (
                str(data.get("name", "")).strip().lower() == COMPOSER_PKG_NAME
                and isinstance(data.get("version"), str)
            ):
                parsed = parse_semver(data["version"])
                if parsed:
                    return parsed
    except Exception:
        pass

    # 2. Text regex fallback
    ver_pat = r"(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)"
    patterns = [
        rf'["\']?yurunsoft/yurun-http["\']?\s*:\s*["\']?[~^=<> ]*v?{ver_pat}',
        rf'"name"\s*:\s*"yurunsoft/yurun-http"[\s\S]{{0,200}}?"version"\s*:\s*"v?{ver_pat}"',
        rf"yurun-?http[@/:\s]+[~^]?v?{ver_pat}",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            parsed = parse_semver(m.group(1))
            if parsed:
                return parsed

    return None


class YurunHttpAuditPlugin(BasePlugin):
    name = "yurunhttp_cve_2026_151181_audit"
    description = (
        "Passive version compliance check for YurunHttp TLS certificate validation "
        "vulnerabilities (CVE-2026-151181, CVE-2026-151184, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "yurunhttp_cve_2026_151181_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(YURUNHTTP_ALL_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _scan_manifest_dir(self, base_dir: str) -> Tuple[Optional[SemVer], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "composer.lock",
            os.path.join("vendor", "composer", "installed.json"),
            "composer.json",
        )
        for rel_path in candidate_files:
            fpath = os.path.join(base_dir, rel_path)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {rel_path}: {e}")
                continue
            if "yurun-http" not in content.lower():
                continue
            parsed = extract_yurunhttp_version_from_text(content)
            if parsed:
                evidence.append(
                    f"Detected {COMPOSER_PKG_NAME} {format_semver(parsed)} in {rel_path}"
                )
                return parsed, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("yurunhttp_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        detected: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied yurunhttp_version option: {raw_version}")
            detected = parse_semver(str(raw_version))
            if not detected:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(YURUNHTTP_ALL_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized YurunHttp version format: '{raw_version}'.",
                    "remediation": (
                        f"Upgrade `{COMPOSER_PKG_NAME}` to 5.2.0 or later and regenerate composer.lock."
                    ),
                    "evidence": evidence,
                }
        elif project_dir:
            detected, scan_ev = self._scan_manifest_dir(str(project_dir))
            evidence.extend(scan_ev)

        if not detected:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(YURUNHTTP_ALL_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine YurunHttp (`yurunsoft/yurun-http`) version "
                    "(provide --version or --project-dir containing composer.lock / composer.json / vendor/composer/installed.json)."
                ),
                "remediation": (
                    f"Ensure `{COMPOSER_PKG_NAME}` is upgraded to 5.2.0 or later to address both "
                    f"{YURUNHTTP_DEFAULT_CA_CVE} and {YURUNHTTP_SWOOLE_H2_CVE}."
                ),
                "evidence": evidence,
            }

        ver_str = format_semver(detected)
        is_vuln, matched_cves, fixed_version, reason = evaluate_yurunhttp_version(detected)

        if is_vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_str,
                "fixed_version": fixed_version,
                "finding": reason,
                "remediation": (
                    f"Upgrade `{COMPOSER_PKG_NAME}` to {fixed_version} or later immediately "
                    "and verify TLS certificate validation is enabled for all HTTP/HTTPS and Swoole HTTP/2 requests."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(YURUNHTTP_ALL_CVES),
            "severity": "NONE",
            "detected_version": ver_str,
            "fixed_version": fixed_version,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="YurunHttp CVE-2026-151181 / CVE-2026-151184 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target hostname or local PHP Composer project directory"
    )
    parser.add_argument(
        "--version",
        dest="yurunhttp_version",
        help="Override detected `yurunsoft/yurun-http` version (e.g. 5.1.0 or 5.1.5)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing composer.lock / composer.json",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.yurunhttp_version:
        opts["yurunhttp_version"] = args.yurunhttp_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(YurunHttpAuditPlugin(args.target, opts).run_audit())
