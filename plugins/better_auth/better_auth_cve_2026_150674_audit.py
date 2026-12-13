#!/usr/bin/env python3
"""
RTMS Audit Plugin — Better Auth Multi-CVE Critical Compliance Audit
Target CVEs (2 Critical CVEs, CVSS v4.0: 9.1):
  - CVE-2026-150674 (CVSS v4.0: 9.1, Critical): Authentication bypass in the
    `better-auth` `emailOTP` plugin affecting versions >= 1.3.7 and < 1.7.16,
    as well as >= 1.8.0-beta.0 and < 1.8.0-beta.5.
  - CVE-2026-150675 (CVSS v4.0: 9.1, Critical): Two-factor authentication bypass
    in `@better-auth/electron` affecting versions >= 1.5.0-beta.12 and < 1.7.16,
    as well as >= 1.8.0-beta.0 and < 1.8.0-beta.5.

Fixed Versions:
  - 1.7.16+ (1.7.x stable release line)
  - 1.8.0-beta.5+ (1.8.0 prerelease line)

Strictly read-only passive compliance check via supplied version strings or
read-only local Node.js dependency manifest inspection (`package-lock.json`,
`package.json`, `yarn.lock`, `pnpm-lock.yaml`).
Does NOT execute npm/node, send authentication requests, or modify files.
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


BETTER_AUTH_CORE_CVE = "CVE-2026-150674"
BETTER_AUTH_ELECTRON_CVE = "CVE-2026-150675"
BETTER_AUTH_ALL_CVES: List[str] = [BETTER_AUTH_CORE_CVE, BETTER_AUTH_ELECTRON_CVE]

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]

SEMVER_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?"
)


def parse_semver(text: str) -> Optional[SemVer]:
    """
    Parse a SemVer 2.0.0 string into (major, minor, patch, prerelease_tuple).
    Examples:
      - '1.7.15' -> (1, 7, 15, ())
      - '^1.8.0-beta.4' -> (1, 8, 0, ('beta', 4))
      - '1.5.0-beta.12' -> (1, 5, 0, ('beta', 12))
    """
    if not text:
        return None
    m = SEMVER_RE.search(text.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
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
    """Format a SemVer tuple back into a canonical version string."""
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
            # SemVer 2.0.0: numeric identifiers always have lower precedence than non-numeric
            return -1 if is_int_a else 1
        return -1 if str(part_a) < str(part_b) else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


CORE_MIN_1: SemVer = (1, 3, 7, ())
ELECTRON_MIN_1: SemVer = (1, 5, 0, ("beta", 12))
FIXED_STABLE: SemVer = (1, 7, 16, ())
BETA_MIN: SemVer = (1, 8, 0, ("beta", 0))
FIXED_BETA: SemVer = (1, 8, 0, ("beta", 5))


def _in_range(ver: SemVer, low_inc: SemVer, high_exc: SemVer) -> bool:
    return compare_semver(ver, low_inc) >= 0 and compare_semver(ver, high_exc) < 0


def evaluate_better_auth_version(
    version: SemVer,
    package: str = "better-auth",
) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate a parsed SemVer for `better-auth` or `@better-auth/electron`.
    Returns (is_vulnerable, matched_cves, fixed_version_str, reason).
    """
    ver_str = format_semver(version)
    pkg_norm = package.strip().lower()

    if pkg_norm == "@better-auth/electron":
        if _in_range(version, ELECTRON_MIN_1, FIXED_STABLE):
            return (
                True,
                [BETTER_AUTH_ELECTRON_CVE],
                "1.7.16",
                (
                    f"@better-auth/electron {ver_str} is in the affected range "
                    f"1.5.0-beta.12 to < 1.7.16 for {BETTER_AUTH_ELECTRON_CVE} "
                    "(2FA bypass, CVSS v4.0 9.1)."
                ),
            )
        if _in_range(version, BETA_MIN, FIXED_BETA):
            return (
                True,
                [BETTER_AUTH_ELECTRON_CVE],
                "1.8.0-beta.5",
                (
                    f"@better-auth/electron {ver_str} is in the affected prerelease range "
                    f"1.8.0-beta.0 to < 1.8.0-beta.5 for {BETTER_AUTH_ELECTRON_CVE} "
                    "(2FA bypass, CVSS v4.0 9.1)."
                ),
            )
        fixed = "1.8.0-beta.5" if version[:3] >= (1, 8, 0) else "1.7.16"
        return (
            False,
            [],
            fixed,
            f"@better-auth/electron {ver_str} is not affected by {BETTER_AUTH_ELECTRON_CVE}.",
        )

    # Default: core `better-auth` package
    if _in_range(version, CORE_MIN_1, FIXED_STABLE):
        return (
            True,
            [BETTER_AUTH_CORE_CVE],
            "1.7.16",
            (
                f"better-auth {ver_str} is in the affected range "
                f"1.3.7 to < 1.7.16 for {BETTER_AUTH_CORE_CVE} "
                "(emailOTP authentication bypass, CVSS v4.0 9.1)."
            ),
        )
    if _in_range(version, BETA_MIN, FIXED_BETA):
        return (
            True,
            [BETTER_AUTH_CORE_CVE],
            "1.8.0-beta.5",
            (
                f"better-auth {ver_str} is in the affected prerelease range "
                f"1.8.0-beta.0 to < 1.8.0-beta.5 for {BETTER_AUTH_CORE_CVE} "
                "(emailOTP authentication bypass, CVSS v4.0 9.1)."
            ),
        )
    fixed = "1.8.0-beta.5" if version[:3] >= (1, 8, 0) else "1.7.16"
    return (
        False,
        [],
        fixed,
        f"better-auth {ver_str} is not affected by {BETTER_AUTH_CORE_CVE}.",
    )


def extract_package_versions_from_text(content: str) -> Dict[str, SemVer]:
    """
    Passively extract `better-auth` and `@better-auth/electron` versions from
    JSON (`package.json`, `package-lock.json`) or lockfile text (`yarn.lock`, `pnpm-lock.yaml`).
    """
    found: Dict[str, SemVer] = {}
    if not content:
        return found

    clean = content.strip()

    # 1. Try JSON manifest / lockfile parsing first
    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            packages = data.get("packages")
            if isinstance(packages, dict):
                for pkg_name in ("better-auth", "@better-auth/electron"):
                    for key in (f"node_modules/{pkg_name}", pkg_name):
                        entry = packages.get(key)
                        if isinstance(entry, dict) and isinstance(entry.get("version"), str):
                            parsed = parse_semver(entry["version"])
                            if parsed and pkg_name not in found:
                                found[pkg_name] = parsed
            for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = data.get(sec)
                if isinstance(deps, dict):
                    for pkg_name in ("better-auth", "@better-auth/electron"):
                        if pkg_name in found:
                            continue
                        val = deps.get(pkg_name)
                        if isinstance(val, str):
                            parsed = parse_semver(val)
                            if parsed:
                                found[pkg_name] = parsed
                        elif isinstance(val, dict) and isinstance(val.get("version"), str):
                            parsed = parse_semver(val["version"])
                            if parsed:
                                found[pkg_name] = parsed
        if found:
            return found
    except Exception:
        pass

    # 2. Text / lockfile regex patterns
    ver_pat = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
    pkg_patterns = {
        "@better-auth/electron": [
            rf'["\']?@better-auth/electron["\']?\s*:\s*["\']?[~^=<> ]*v?{ver_pat}',
            rf"@better-auth/electron@[^\r\n]*?\n\s+version\s+[\"']?{ver_pat}[\"']?",
            rf"@better-auth/electron[@/:\s]+[~^]?v?{ver_pat}",
        ],
        "better-auth": [
            rf'(?<![/@A-Za-z0-9_-])["\']?better-auth["\']?\s*:\s*["\']?[~^=<> ]*v?{ver_pat}',
            rf"(?<![/@A-Za-z0-9_-])better-auth@[^\r\n]*?\n\s+version\s+[\"']?{ver_pat}[\"']?",
            rf"(?<![/@A-Za-z0-9_-])better-auth[@/:\s]+[~^]?v?{ver_pat}",
        ],
    }
    for pkg_name, patterns in pkg_patterns.items():
        if pkg_name in found:
            continue
        for pat in patterns:
            m = re.search(pat, clean, re.IGNORECASE)
            if m:
                parsed = parse_semver(m.group(1))
                if parsed:
                    found[pkg_name] = parsed
                    break

    return found


class BetterAuthAuditPlugin(BasePlugin):
    name = "better_auth_cve_2026_150674_audit"
    description = (
        "Passive version compliance check for better-auth and @better-auth/electron "
        "authentication bypass vulnerabilities (CVE-2026-150674, CVE-2026-150675, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "better_auth_cve_2026_150674_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(BETTER_AUTH_ALL_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _scan_manifest_dir(self, base_dir: str) -> Tuple[Dict[str, SemVer], List[str]]:
        detected: Dict[str, SemVer] = {}
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return detected, evidence

        candidate_files = (
            "package-lock.json",
            "package.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        )
        for fname in candidate_files:
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {fname}: {e}")
                continue
            if "better-auth" not in content:
                continue
            extracted = extract_package_versions_from_text(content)
            for pkg_name, ver in extracted.items():
                if pkg_name not in detected:
                    detected[pkg_name] = ver
                    evidence.append(f"Detected {pkg_name} {format_semver(ver)} in {fname}")
            if len(detected) == 2:
                break

        return detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_core = self.options.get("better_auth_version") or self.options.get("version")
        raw_electron = self.options.get("electron_version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        detected: Dict[str, SemVer] = {}
        parse_errors: List[str] = []

        if raw_core:
            evidence.append(f"Using supplied better-auth version option: {raw_core}")
            parsed_core = parse_semver(str(raw_core))
            if parsed_core:
                detected["better-auth"] = parsed_core
            else:
                parse_errors.append(f"better-auth='{raw_core}'")

        if raw_electron:
            evidence.append(f"Using supplied @better-auth/electron version option: {raw_electron}")
            parsed_el = parse_semver(str(raw_electron))
            if parsed_el:
                detected["@better-auth/electron"] = parsed_el
            else:
                parse_errors.append(f"@better-auth/electron='{raw_electron}'")

        if not detected and not parse_errors and project_dir:
            scanned, scan_ev = self._scan_manifest_dir(str(project_dir))
            detected.update(scanned)
            evidence.extend(scan_ev)

        if parse_errors and not detected:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(BETTER_AUTH_ALL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized version format for: {', '.join(parse_errors)}.",
                "remediation": (
                    "Upgrade `better-auth` and `@better-auth/electron` to 1.7.16+ "
                    "(or 1.8.0-beta.5+ on the 1.8 beta channel)."
                ),
                "evidence": evidence,
            }

        if not detected:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(BETTER_AUTH_ALL_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine better-auth / @better-auth/electron version "
                    "(provide --version, --electron-version, or --project-dir containing package.json / lockfiles)."
                ),
                "remediation": (
                    "Ensure `better-auth` and `@better-auth/electron` are upgraded to 1.7.16+ "
                    "(or 1.8.0-beta.5+ on the 1.8 beta channel)."
                ),
                "evidence": evidence,
            }

        matched_cves: List[str] = []
        findings: List[str] = []
        fixed_versions: List[str] = []
        detected_packages: Dict[str, str] = {}

        for pkg_name in ("better-auth", "@better-auth/electron"):
            if pkg_name not in detected:
                continue
            ver = detected[pkg_name]
            ver_str = format_semver(ver)
            detected_packages[pkg_name] = ver_str
            is_vuln, pkg_cves, pkg_fixed, pkg_reason = evaluate_better_auth_version(ver, package=pkg_name)
            findings.append(pkg_reason)
            if is_vuln:
                matched_cves.extend(pkg_cves)
                if pkg_fixed not in fixed_versions:
                    fixed_versions.append(pkg_fixed)

        matched_cves = sorted(set(matched_cves))
        if len(detected_packages) == 1:
            ver_display = next(iter(detected_packages.values()))
        else:
            ver_display = ", ".join(f"{k}={v}" for k, v in detected_packages.items())

        if matched_cves:
            fixed_display = " / ".join(fixed_versions)
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "detected_packages": detected_packages,
                "fixed_version": fixed_display,
                "finding": " ".join(findings),
                "remediation": (
                    f"Upgrade affected better-auth package(s) to {fixed_display} or later immediately "
                    "and regenerate lockfiles."
                ),
                "evidence": evidence,
            }

        fixed_display = "1.8.0-beta.5" if any(v[:3] >= (1, 8, 0) for v in detected.values()) else "1.7.16"
        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(BETTER_AUTH_ALL_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "detected_packages": detected_packages,
            "fixed_version": fixed_display,
            "finding": " ".join(findings),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Better Auth CVE-2026-150674 / CVE-2026-150675 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target hostname or local Node.js project directory"
    )
    parser.add_argument(
        "--version",
        dest="better_auth_version",
        help="Override detected `better-auth` version (e.g. 1.7.15 or 1.8.0-beta.4)",
    )
    parser.add_argument(
        "--electron-version",
        dest="electron_version",
        help="Override detected `@better-auth/electron` version (e.g. 1.7.15 or 1.5.0-beta.12)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing package.json / lockfiles",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.better_auth_version:
        opts["better_auth_version"] = args.better_auth_version
    if args.electron_version:
        opts["electron_version"] = args.electron_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(BetterAuthAuditPlugin(args.target, opts).run_audit())
