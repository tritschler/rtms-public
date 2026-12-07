#!/usr/bin/env python3
"""
RTMS Audit Plugin — Shibboleth Service Provider / OpenSAML C++ Compliance Audit
Target CVE:
  - CVE-2026-145755 (CVSS v4.0: 9.1, Critical): The OpenSAML C++ library before 3.3.2,
    as used by the Shibboleth Service Provider (e.g., before 3.6.1 on Windows),
    contains a SAML message validation weakness affecting default ECP and SOAP
    endpoints that can allow access control bypass.

Affected Versions:
  - OpenSAML C++ < 3.3.2 (fixed in 3.3.2)
  - Shibboleth Service Provider < 3.6.1 (fixed in 3.6.1 on Windows, or via
    OpenSAML C++ >= 3.3.2 on Linux/Unix distributions)

Strictly read-only passive version compliance check via public Shibboleth SP
status/metadata HTTP(S) responses or supplied version string.
"""

import argparse
import re
import ssl
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


OPENSAML_FIXED_VERSION = (3, 3, 2)
SHIBBOLETH_SP_FIXED_VERSION = (3, 6, 1)


def parse_shibboleth_version(
    text: str,
    default_component: str = "shibboleth_sp",
) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """
    Parse an OpenSAML C++ or Shibboleth Service Provider version string into
    (component, (major, minor, patch)).

    Supported components:
      - 'opensaml': OpenSAML C++ library (fixed in 3.3.2)
      - 'shibboleth_sp': Shibboleth Service Provider (fixed in 3.6.1)

    Examples:
      - 'OpenSAML/3.3.1' -> ('opensaml', (3, 3, 1))
      - 'libopensaml 3.3.2' -> ('opensaml', (3, 3, 2))
      - '<Version opensaml="3.3.1">3.6.0</Version>' -> ('opensaml', (3, 3, 1))
      - 'Shibboleth/3.6.0' -> ('shibboleth_sp', (3, 6, 0))
      - 'Shibboleth SP 3.6.1' -> ('shibboleth_sp', (3, 6, 1))
      - '3.6.0' -> ('shibboleth_sp', (3, 6, 0))
    """
    if not text:
        return None

    cleaned = text.strip()
    comp_default = "opensaml" if str(default_component).lower() in ("opensaml", "opensaml_cpp", "libopensaml") else "shibboleth_sp"

    # Prefer explicit OpenSAML C++ version when reported alongside Shibboleth SP
    opensaml_patterns = [
        r"(?:lib)?opensaml(?:[-_\s]*c\+\+)?[\s/:=\"']+v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?",
        r"<opensaml[^>]*>\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*</opensaml>",
    ]
    for pat in opensaml_patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            return ("opensaml", (int(m.group(1)), int(m.group(2)), int(m.group(3))))

    shib_patterns = [
        r"shibboleth(?:[-_\s]+(?:sp|service\s+provider))?[\s/:=\"']+v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?",
        r"<shibboleth(?:version)?[^>]*>\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*</shibboleth(?:version)?>",
        r"<version[^>]*>\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*</version>",
        r'["\'](?:shibboleth_version|sp_version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?["\']',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-.][A-Za-z0-9.]+)?\s*$",
    ]
    for pat in shib_patterns:
        m = re.search(pat, cleaned, re.IGNORECASE)
        if m:
            comp = comp_default if pat.startswith("^") else "shibboleth_sp"
            return (comp, (int(m.group(1)), int(m.group(2)), int(m.group(3))))

    return None


def is_shibboleth_version_vulnerable(
    version: Tuple[int, int, int],
    component: str = "shibboleth_sp",
) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-145755:
      - OpenSAML C++: < 3.3.2 -> vulnerable (fixed in 3.3.2)
      - Shibboleth Service Provider: < 3.6.1 -> vulnerable (fixed in 3.6.1)
    """
    if component == "opensaml":
        return (version < OPENSAML_FIXED_VERSION), "3.3.2"
    return (version < SHIBBOLETH_SP_FIXED_VERSION), "3.6.1"


class ShibbolethSPAuditPlugin(BasePlugin):
    name = "shibboleth_sp_cve_2026_145755_audit"
    description = (
        "Passive version compliance check for OpenSAML C++ and Shibboleth Service Provider "
        "SAML access control bypass vulnerability (CVE-2026-145755, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "shibboleth_sp_cve_2026_145755_audit",
            "description": (
                "Passive version compliance check for OpenSAML C++ and Shibboleth Service Provider "
                "SAML access control bypass vulnerability (CVE-2026-145755, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145755",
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

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[Tuple[str, Tuple[int, int, int]]], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/Shibboleth.sso/Status", "/Shibboleth.sso/Metadata", "/Shibboleth.sso/Session", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/xml,text/xml,text/html,*/*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(131072).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            lower = combined.lower()
            if "shibboleth" in lower or "opensaml" in lower:
                evidence.append(f"Shibboleth/OpenSAML indicators detected on {path}")
                parsed = parse_shibboleth_version(combined)
                if parsed:
                    comp, ver = parsed
                    ver_str = f"{ver[0]}.{ver[1]}.{ver[2]}"
                    evidence.append(f"Detected {comp} version from {path}: {ver_str}")
                    return parsed, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        component_opt = str(self.options.get("component") or "shibboleth_sp")
        raw_version = (
            self.options.get("shibboleth_version")
            or self.options.get("opensaml_version")
            or self.options.get("version")
        )
        if self.options.get("opensaml_version") and not self.options.get("component"):
            component_opt = "opensaml"

        evidence: List[str] = []
        parsed: Optional[Tuple[str, Tuple[int, int, int]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_shibboleth_version(str(raw_version), default_component=component_opt)
            if not parsed:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": ["CVE-2026-145755"],
                    "severity": "INFO",
                    "finding": f"Unrecognized Shibboleth SP / OpenSAML version format: '{raw_version}'.",
                    "remediation": (
                        "Upgrade OpenSAML C++ to 3.3.2 or later (Shibboleth Service Provider 3.6.1+ on Windows) "
                        "and review ECP/SOAP endpoint exposure."
                    ),
                    "evidence": evidence,
                }
        else:
            parsed, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-145755"],
                "severity": "INFO",
                "finding": "Could not passively determine Shibboleth SP or OpenSAML C++ version.",
                "remediation": (
                    "Verify installed OpenSAML C++ (>= 3.3.2) and Shibboleth Service Provider (>= 3.6.1 on Windows) "
                    "packages locally via OS package manager or Shibboleth status handler."
                ),
                "evidence": evidence,
            }

        component, ver_tuple = parsed
        vuln, fixed = is_shibboleth_version_vulnerable(ver_tuple, component=component)
        ver_display = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"
        product_label = "OpenSAML C++" if component == "opensaml" else "Shibboleth Service Provider"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-145755"],
                "severity": "CRITICAL",
                "cvss": 9.1,
                "component": component,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{product_label} {ver_display} is vulnerable to CVE-2026-145755 "
                    f"(SAML access control bypass via ECP/SOAP message validation flaw; fixed in {fixed})."
                ),
                "remediation": (
                    f"Upgrade {product_label} to version {fixed} or later immediately "
                    "(OpenSAML C++ >= 3.3.2 / Shibboleth SP >= 3.6.1 on Windows) and disable unused ECP/SOAP endpoints."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-145755"],
            "severity": "NONE",
            "component": component,
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"{product_label} {ver_display} is at or above patched baseline {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Shibboleth SP / OpenSAML C++ CVE-2026-145755 Passive Audit")
    parser.add_argument("--target", required=True, help="Target Shibboleth SP URL or hostname")
    parser.add_argument("--version", dest="shibboleth_version", help="Override detected version (e.g. '3.6.0' or 'OpenSAML/3.3.1')")
    parser.add_argument(
        "--component",
        choices=["shibboleth_sp", "opensaml"],
        default="shibboleth_sp",
        help="Component type when providing a bare version string (default: shibboleth_sp)",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {"component": args.component}
    if args.shibboleth_version:
        opts["shibboleth_version"] = args.shibboleth_version
    print(ShibbolethSPAuditPlugin(args.target, opts).run_audit())
