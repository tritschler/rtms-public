#!/usr/bin/env python3
"""
RTMS Audit Plugin — SAP Cloud SDK for JS OpenAPI Generator Compliance Audit
Target CVE:
  - CVE-2026-120166 (CVSS v3.1: 9.6, Critical): SAP Cloud SDK for JavaScript
    OpenAPI Generator (@sap-cloud-sdk/openapi-generator) versions >= 1.41.0
    and < 4.9.2 contain a code injection vulnerability when processing OpenAPI
    specifications (unescaped operation.pathPattern interpolation).

Affected Versions:
  - @sap-cloud-sdk/openapi-generator >= 1.41.0 and < 4.9.2 (Fixed in 4.9.2)

Strictly read-only passive compliance check via supplied version string or
read-only local JavaScript dependency manifest inspection (package.json,
package-lock.json, yarn.lock, pnpm-lock.yaml).
Does NOT execute npm/node or process untrusted OpenAPI specifications.
"""

import argparse
import json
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


SAP_CLOUD_SDK_CVES: List[str] = ["CVE-2026-120166"]
MIN_AFFECTED_VERSION: Tuple[int, int, int] = (1, 41, 0)
FIXED_VERSION: Tuple[int, int, int] = (4, 9, 2)
FIXED_VERSION_STR = "4.9.2"


def parse_sap_cloud_sdk_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a @sap-cloud-sdk/openapi-generator semantic version string into
    (major, minor, patch).
    Examples:
      - '4.9.1' -> (4, 9, 1)
      - '^1.41.0' -> (1, 41, 0)
      - '@sap-cloud-sdk/openapi-generator@4.8.0' -> (4, 8, 0)
      - '"@sap-cloud-sdk/openapi-generator": "^4.9.1"' -> (4, 9, 1)
    """
    if not text:
        return None

    clean = text.strip()

    # 1. Try JSON parsing for package.json / package-lock.json snippets
    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            # package-lock.json v2/v3 "packages"
            packages = data.get("packages")
            if isinstance(packages, dict):
                for key in (
                    "node_modules/@sap-cloud-sdk/openapi-generator",
                    "@sap-cloud-sdk/openapi-generator",
                ):
                    entry = packages.get(key)
                    if isinstance(entry, dict) and isinstance(entry.get("version"), str):
                        m = re.search(r"(\d+)\.(\d+)\.(\d+)", entry["version"])
                        if m:
                            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            # package.json dependencies / devDependencies / peerDependencies
            for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                deps = data.get(sec)
                if isinstance(deps, dict):
                    val = deps.get("@sap-cloud-sdk/openapi-generator")
                    if isinstance(val, str):
                        m = re.search(r"(\d+)\.(\d+)\.(\d+)", val)
                        if m:
                            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
                    elif isinstance(val, dict) and isinstance(val.get("version"), str):
                        m = re.search(r"(\d+)\.(\d+)\.(\d+)", val["version"])
                        if m:
                            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except Exception:
        pass

    # 2. Text / lockfile regex patterns
    patterns = [
        r'["\']?@sap-cloud-sdk/openapi-generator["\']?\s*:\s*["\']?[~^=<> ]*v?(\d+)\.(\d+)\.(\d+)',
        r"@sap-cloud-sdk/openapi-generator@[^\r\n]*?\n\s+version\s+[\"']?(\d+)\.(\d+)\.(\d+)[\"']?",
        r"@sap-cloud-sdk/openapi-generator[@/:\s]+[~^]?v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*[~^=]?v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))

    return None


def is_sap_cloud_sdk_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-120166:
      - 1.41.0 <= v < 4.9.2 -> Vulnerable (fixed in 4.9.2)
      - < 1.41.0 or >= 4.9.2 -> Compliant
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    if MIN_AFFECTED_VERSION <= version < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"SAP Cloud SDK for JS OpenAPI Generator {ver_str} is in the affected range "
                f">= 1.41.0 and < {FIXED_VERSION_STR} for CVE-2026-120166 (code injection, CVSS 9.6)."
            ),
        )
    return (
        False,
        FIXED_VERSION_STR,
        (
            f"SAP Cloud SDK for JS OpenAPI Generator {ver_str} is compliant against "
            f"CVE-2026-120166 (fixed in {FIXED_VERSION_STR})."
        ),
    )


class SapCloudSdkJsAuditPlugin(BasePlugin):
    name = "sap_cloud_sdk_js_cve_2026_120166_audit"
    description = (
        "Passive version compliance check for SAP Cloud SDK for JavaScript OpenAPI Generator "
        "code injection vulnerability (CVE-2026-120166, CVSS 9.6)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "sap_cloud_sdk_js_cve_2026_120166_audit",
            "description": (
                "Passive version compliance check for SAP Cloud SDK for JavaScript OpenAPI Generator "
                "code injection vulnerability (CVE-2026-120166, CVSS 9.6)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-120166",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _scan_manifest_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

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
                    content = f.read(1048576)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {fname}: {e}")
                continue
            if "@sap-cloud-sdk/openapi-generator" not in content:
                continue
            parsed = parse_sap_cloud_sdk_version(content)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(
                    f"Detected @sap-cloud-sdk/openapi-generator {ver_str} in {fname}"
                )
                return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("sdk_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied sdk_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_manifest_dir(str(project_dir))
            evidence.extend(scan_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_CLOUD_SDK_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine @sap-cloud-sdk/openapi-generator version "
                    "(provide --version or --project-dir containing package.json / lockfiles)."
                ),
                "remediation": (
                    f"Upgrade @sap-cloud-sdk/openapi-generator to version {FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_sap_cloud_sdk_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_CLOUD_SDK_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized @sap-cloud-sdk/openapi-generator version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade @sap-cloud-sdk/openapi-generator to version {FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_sap_cloud_sdk_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(SAP_CLOUD_SDK_CVES),
                "severity": "CRITICAL",
                "cvss": 9.6,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade @sap-cloud-sdk/openapi-generator to version {fixed} or later "
                    "(`npm install @sap-cloud-sdk/openapi-generator@latest`) and regenerate any "
                    "clients built from external OpenAPI specifications."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SAP_CLOUD_SDK_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SAP Cloud SDK for JS OpenAPI Generator CVE-2026-120166 Passive Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target hostname or local Node.js project directory"
    )
    parser.add_argument(
        "--version",
        dest="sdk_version",
        help="Override detected @sap-cloud-sdk/openapi-generator version (e.g. 4.9.1)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing package.json / lockfiles",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.sdk_version:
        opts["sdk_version"] = args.sdk_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(SapCloudSdkJsAuditPlugin(args.target, opts).run_audit())
