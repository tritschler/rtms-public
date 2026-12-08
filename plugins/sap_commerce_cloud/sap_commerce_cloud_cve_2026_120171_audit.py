#!/usr/bin/env python3
"""
RTMS Audit Plugin — SAP Commerce Cloud yForms Configuration Compliance Audit
Target CVE:
  - CVE-2026-120171 (CVSS v3.1: 10.0, Critical): A configuration issue in
    affected SAP Commerce Cloud deployments (COM_CLOUD 2211-JDK21 yForms)
    resulted in unintended external access to an internal component.

Affected Versions:
  - SAP Commerce Cloud yForms: COM_CLOUD 2211-JDK21 (prior to December 2026
    SAP Security Patch / patch release 2211.36-JDK21+)

Strictly read-only passive version compliance check via supplied SAP Commerce
Cloud release version string or passive HTTP(S) header/metadata inspection.
Does NOT submit unauthorized operations or modify content.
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


SAP_COMMERCE_CVES: List[str] = ["CVE-2026-120171"]
MIN_SAFE_2211_PATCH = 36
RECOMMENDED_FIXED_VERSION = "COM_CLOUD 2211.36-JDK21+ (Dec 2026 Patch)"


def parse_sap_commerce_version(
    text: str,
) -> Optional[Tuple[int, Optional[int], bool]]:
    """
    Parse a SAP Commerce Cloud release string into (release_code, patch_num_or_None, is_jdk21).
    Examples:
      - 'COM_CLOUD 2211-JDK21' -> (2211, None, True)
      - 'COM_CLOUD 2211.35-JDK21' -> (2211, 35, True)
      - '2211.36-JDK21' -> (2211, 36, True)
      - 'SAP Commerce Cloud 2211-JDK21' -> (2211, None, True)
      - '2205.20' -> (2205, 20, False)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"(?:COM_CLOUD|SAP\s+Commerce(?:\s+Cloud)?|Hybris)[\s/:_-]*(2\d{3})(?:\.(\d{1,3}))?(?:[\s._-]*JDK\s*(21|17))?",
        r"^\s*(2\d{3})(?:\.(\d{1,3}))?(?:[\s._-]*JDK\s*(21|17))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            rel = int(m.group(1))
            patch = int(m.group(2)) if m.group(2) is not None else None
            jdk = m.group(3)
            is_jdk21 = jdk == "21" or ("jdk21" in clean.lower())
            return (rel, patch, is_jdk21)

    return None


def format_sap_commerce_version(
    release: int, patch: Optional[int], is_jdk21: bool
) -> str:
    base = f"{release}.{patch}" if patch is not None else str(release)
    return f"COM_CLOUD {base}-JDK21" if is_jdk21 else f"COM_CLOUD {base}"


def is_sap_commerce_version_vulnerable(
    release: int, patch: Optional[int], is_jdk21: bool
) -> Tuple[bool, str, str]:
    """
    Evaluate a SAP Commerce Cloud release against CVE-2026-120171 (CVSS 10.0):
      - COM_CLOUD 2211-JDK21 without patch >= 2211.36 -> Vulnerable
      - COM_CLOUD 2211.36-JDK21+ or other releases -> Compliant
    """
    ver_str = format_sap_commerce_version(release, patch, is_jdk21)
    if release == 2211 and is_jdk21:
        if patch is None or patch < MIN_SAFE_2211_PATCH:
            return (
                True,
                RECOMMENDED_FIXED_VERSION,
                (
                    f"SAP Commerce Cloud {ver_str} is affected by CVE-2026-120171 (CVSS 10.0, "
                    f"yForms unintended external access configuration issue; requires patch >= 2211.{MIN_SAFE_2211_PATCH}-JDK21)."
                ),
            )
        return (
            False,
            RECOMMENDED_FIXED_VERSION,
            (
                f"SAP Commerce Cloud {ver_str} meets or exceeds December 2026 patched baseline "
                f"2211.{MIN_SAFE_2211_PATCH}-JDK21 (compliant for CVE-2026-120171)."
            ),
        )

    return (
        False,
        RECOMMENDED_FIXED_VERSION,
        f"SAP Commerce Cloud {ver_str} is outside the affected COM_CLOUD 2211-JDK21 baseline.",
    )


class SapCommerceCloudAuditPlugin(BasePlugin):
    name = "sap_commerce_cloud_cve_2026_120171_audit"
    description = (
        "Passive version compliance check for SAP Commerce Cloud yForms unintended "
        "external access configuration flaw (CVE-2026-120171, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "sap_commerce_cloud_cve_2026_120171_audit",
            "description": (
                "Passive version compliance check for SAP Commerce Cloud yForms unintended "
                "external access configuration flaw (CVE-2026-120171, CVSS 10.0)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-120171",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "http" if port in (80, 9001) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/backoffice/login.zul", "/yacceleratorstorefront/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,*/*",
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
                "sap commerce" in lower_combined
                or "com_cloud" in lower_combined
                or "hybris" in lower_combined
                or "yforms" in lower_combined
            ):
                evidence.append(f"SAP Commerce Cloud indicators detected on {path}")
                parsed = parse_sap_commerce_version(combined)
                if parsed:
                    ver_str = format_sap_commerce_version(*parsed)
                    evidence.append(f"SAP Commerce Cloud release extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("commerce_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied commerce_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_COMMERCE_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine SAP Commerce Cloud release version.",
                "remediation": (
                    "Verify the deployed SAP Commerce Cloud release in Cloud Portal (check for "
                    "COM_CLOUD 2211-JDK21 with yForms enabled), apply the December 2026 SAP Security "
                    "Note / patch release, and audit external endpoint exposure."
                ),
                "evidence": evidence,
            }

        parsed = parse_sap_commerce_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_COMMERCE_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized SAP Commerce Cloud version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade SAP Commerce Cloud to {RECOMMENDED_FIXED_VERSION} and verify yForms access controls."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_sap_commerce_version_vulnerable(*parsed)
        ver_display = format_sap_commerce_version(*parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(SAP_COMMERCE_CVES),
                "severity": "CRITICAL",
                "cvss": 10.0,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Apply the December 2026 SAP Security Note for CVE-2026-120171 ({fixed}), "
                    "verify that internal yForms / Orbeon components are not exposed to external "
                    "traffic, and audit recent content modifications."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SAP_COMMERCE_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SAP Commerce Cloud CVE-2026-120171 Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target SAP Commerce Cloud URL or hostname")
    parser.add_argument(
        "--version",
        dest="commerce_version",
        help="Override detected SAP Commerce Cloud version (e.g. 'COM_CLOUD 2211-JDK21')",
    )
    args = parser.parse_args()
    opts = {"commerce_version": args.commerce_version} if args.commerce_version else {}
    print(SapCommerceCloudAuditPlugin(args.target, opts).run_audit())
