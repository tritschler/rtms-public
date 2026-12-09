#!/usr/bin/env python3
"""
RTMS Audit Plugin — HCL Commerce Critical Security Compliance Audit
Target CVE:
  - CVE-2026-140900 (CVSS v3.1: 9.8, Critical): A security vulnerability in
    HCL Commerce 8.0.0.0 through 8.0.4.30 could allow denial of service,
    disclosure of user personal data, and unauthorized administrative operations.

Affected Versions:
  - HCL Commerce 8.0.0.0 through 8.0.4.30 (inclusive)

Fixed / Recommended Versions:
  - HCL Commerce > 8.0.4.30 (8.0.4.31+ / latest Fix Pack or HCL Commerce 9.x)

Strictly read-only passive version compliance check via supplied HCL Commerce
version string or passive HTTP(S) header/metadata inspection. Does NOT submit
unauthorized administrative operations or modify content.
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


HCL_COMMERCE_CVES: List[str] = ["CVE-2026-140900"]
MIN_AFFECTED_VERSION: Tuple[int, int, int, int] = (8, 0, 0, 0)
MAX_AFFECTED_VERSION: Tuple[int, int, int, int] = (8, 0, 4, 30)
RECOMMENDED_FIXED_VERSION = "8.0.4.31+ (or HCL Commerce 9.x)"


def parse_hcl_commerce_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse an HCL Commerce / WebSphere Commerce version string into
    (major, minor, mod, fixpack).
    Examples:
      - '8.0.4.30' -> (8, 0, 4, 30)
      - 'HCL Commerce 8.0.4.25' -> (8, 0, 4, 25)
      - 'WebSphere Commerce 8.0.0.0' -> (8, 0, 0, 0)
      - 'HCL Commerce 8.0.4 FP30' -> (8, 0, 4, 30)
      - '9.1.16.0' -> (9, 1, 16, 0)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"x-(?:hcl-commerce|wcs)-version\s*:\s*v?(\d+)\.(\d+)\.(\d+)(?:[\.\s_-]*(?:FP)?(\d+))?",
        r"(?:HCL|IBM\s+WebSphere|WebSphere)\s+Commerce[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)(?:[\.\s_-]*(?:FP)?(\d+))?",
        r'["\'](?:commerceVersion|hclCommerceVersion|wcsVersion|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[\.\s_-]*(?:FP)?(\d+))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)) if m.group(4) is not None else 0,
            )
    return None


def format_hcl_commerce_version(version: Tuple[int, int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}.{version[3]}"


def is_hcl_commerce_version_vulnerable(
    version: Tuple[int, int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate an HCL Commerce version tuple against CVE-2026-140900 (CVSS 9.8):
      - 8.0.0.0 <= version <= 8.0.4.30 -> Vulnerable
      - > 8.0.4.30 (e.g. 8.0.4.31+, 9.x) or outside 8.0.x -> Compliant
    """
    ver_str = format_hcl_commerce_version(version)
    if MIN_AFFECTED_VERSION <= version <= MAX_AFFECTED_VERSION:
        return (
            True,
            RECOMMENDED_FIXED_VERSION,
            (
                f"HCL Commerce {ver_str} falls within the affected 8.0.0.0–8.0.4.30 range "
                f"for CVE-2026-140900 (CVSS 9.8 Critical: denial of service, personal data "
                f"disclosure, and unauthorized administrative operations)."
            ),
        )

    return (
        False,
        RECOMMENDED_FIXED_VERSION,
        (
            f"HCL Commerce {ver_str} is outside the affected 8.0.0.0–8.0.4.30 range "
            f"(compliant for CVE-2026-140900)."
        ),
    )


class HclCommerceAuditPlugin(BasePlugin):
    name = "hcl_commerce_cve_2026_140900_audit"
    description = (
        "Passive version compliance check for HCL Commerce 8.0.0.0–8.0.4.30 "
        "critical security vulnerability (CVE-2026-140900, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "hcl_commerce_cve_2026_140900_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-140900",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "http" if port in (80, 8080) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/webapp/wcs/stores/servlet/", "/lobtools/", "/wcs/resources/store/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
                },
                method="GET",
            )
            headers_blob = ""
            body = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                if e.headers:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in e.headers.items())
                try:
                    body = e.read(32768).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            lower_combined = combined.lower()
            if (
                "hcl commerce" in lower_combined
                or "websphere commerce" in lower_combined
                or "wc_persistent" in lower_combined
                or "x-hcl-commerce" in lower_combined
                or "/webapp/wcs/" in lower_combined
            ):
                evidence.append(f"HCL Commerce indicators detected on {path}")
                parsed = parse_hcl_commerce_version(combined)
                if parsed:
                    ver_str = format_hcl_commerce_version(parsed)
                    evidence.append(f"HCL Commerce version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("hcl_commerce_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied hcl_commerce_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(HCL_COMMERCE_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine HCL Commerce version.",
                "remediation": (
                    "Verify the deployed HCL Commerce release and Fix Pack level locally "
                    "(e.g. versionInfo.sh) and upgrade beyond 8.0.4.30 (8.0.4.31+ or 9.x)."
                ),
                "evidence": evidence,
            }

        parsed = parse_hcl_commerce_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(HCL_COMMERCE_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized HCL Commerce version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade HCL Commerce to {RECOMMENDED_FIXED_VERSION}."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_hcl_commerce_version_vulnerable(parsed)
        ver_display = format_hcl_commerce_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(HCL_COMMERCE_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Apply the HCL Commerce security fix for CVE-2026-140900 ({fixed}), "
                    "restrict access to administrative endpoints (Management Center / CMC / "
                    "Admin Console), and review administrative audit logs."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(HCL_COMMERCE_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="HCL Commerce CVE-2026-140900 Passive Version Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target HCL Commerce URL or hostname")
    parser.add_argument(
        "--version",
        dest="hcl_commerce_version",
        help="Override detected HCL Commerce version (e.g. 8.0.4.30)",
    )
    args = parser.parse_args()
    opts = (
        {"hcl_commerce_version": args.hcl_commerce_version}
        if args.hcl_commerce_version
        else {}
    )
    print(HclCommerceAuditPlugin(args.target, opts).run_audit())
