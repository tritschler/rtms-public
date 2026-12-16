#!/usr/bin/env python3
"""
RTMS Audit Plugin — GLPI Server-Variable Authentication Bypass Compliance Audit
Target CVE:
  - CVE-2026-133468 (CVSS v4.0: 9.2, Critical): Improper authentication when GLPI
    is configured to authenticate users directly from web server environment
    variables backed by an unsecured request variable.

Affected & Patched Versions:
  - GLPI >= 0.71 and < 11.0.12 (Fixed in 11.0.12+)
  - GLPI 12.0.0 (Fixed in 12.0.1+)

Strictly read-only passive version check via public GLPI HTTP/HTTPS pages
(`/`, `/front/login.php`, `/index.php`, `/apirest.php`) or supplied version string.
Does NOT send authentication headers, attempt logins, or modify application state.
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


GLPI_CVES: List[str] = ["CVE-2026-133468"]

MIN_AFFECTED_VERSION: Tuple[int, int, int] = (0, 71, 0)
FIXED_11_BRANCH: Tuple[int, int, int] = (11, 0, 12)
BRANCH_12_MIN: Tuple[int, int, int] = (12, 0, 0)
FIXED_12_BRANCH: Tuple[int, int, int] = (12, 0, 1)
PATCHED_SUMMARY = "11.0.12 / 12.0.1"


def parse_glpi_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a GLPI version string into (major, minor, patch).
    Examples:
      - '11.0.11' -> (11, 0, 11)
      - '0.71' -> (0, 71, 0)
      - '12.0.0' -> (12, 0, 0)
      - 'GLPI 11.0.12 Copyright (C) Teclib' -> (11, 0, 12)
      - '<link href="/css/palettes/auror.min.css?v=11.0.10">' -> (11, 0, 10)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"(?:GLPI(?:\s+version)?|glpi_version)[^0-9\r\n]{1,20}v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-._][0-9a-zA-Z]+)?\b",
        r"\?(?:v|ver|version)=v?(\d+)\.(\d+)(?:\.(\d+))?\b",
        r'"version"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?"',
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-._][0-9a-zA-Z]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def format_glpi_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def is_glpi_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Evaluate a parsed GLPI version tuple against CVE-2026-133468:
      - 0.71.0 <= version < 11.0.12 -> Vulnerable (patched in 11.0.12)
      - 12.0.0 <= version < 12.0.1  -> Vulnerable (patched in 12.0.1)
      - < 0.71.0, 11.0.12 <= version < 12.0.0, or >= 12.0.1 -> Safe
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = format_glpi_version(version)

    if version < MIN_AFFECTED_VERSION:
        return (
            False,
            PATCHED_SUMMARY,
            f"GLPI {ver_str} precedes 0.71 (outside CVE-2026-133468 advisory range).",
        )

    if MIN_AFFECTED_VERSION <= version < FIXED_11_BRANCH:
        return (
            True,
            "11.0.12",
            f"GLPI {ver_str} is within the affected range (0.71 to < 11.0.12) for CVE-2026-133468 (CVSS v4.0: 9.2).",
        )

    if BRANCH_12_MIN <= version < FIXED_12_BRANCH:
        return (
            True,
            "12.0.1",
            f"GLPI {ver_str} is affected by CVE-2026-133468 (CVSS v4.0: 9.2; fixed in 12.0.1).",
        )

    fixed_ref = "12.0.1" if version >= BRANCH_12_MIN else "11.0.12"
    return (
        False,
        fixed_ref,
        f"GLPI {ver_str} is at or above patched version {fixed_ref} for CVE-2026-133468.",
    )


class GlpiServerVarAuthAuditPlugin(BasePlugin):
    name = "glpi_server_var_auth_cve_2026_133468_audit"
    description = (
        "Passive version compliance check for GLPI server-variable authentication "
        "bypass vulnerability (CVE-2026-133468, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "glpi_server_var_auth_cve_2026_133468_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-133468",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively extract GLPI version from public web pages and static asset query parameters."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        probe_paths = ["/", "/front/login.php", "/index.php", "/apirest.php"]
        for path in probe_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/xhtml+xml,application/json,*/*",
                },
                method="GET",
            )
            body = ""
            headers_blob = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k.lower()}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    headers_blob = " ".join(f"{k.lower()}: {v}" for k, v in e.headers.items()) if e.headers else ""
                    body = e.read(32768).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            body_lower = body.lower()
            headers_lower = headers_blob.lower()
            is_glpi = (
                "glpi -" in body_lower
                or "glpi copyright" in body_lower
                or ("glpi" in body_lower and ("teclib" in body_lower or "/front/login.php" in body_lower or "apirest.php" in body_lower))
                or "glpi_" in headers_lower
                or "/front/login.php" in headers_lower
            )
            if not is_glpi:
                continue

            parsed = parse_glpi_version(body)
            if parsed:
                ver_str = format_glpi_version(parsed)
                evidence.append(f"Passively extracted GLPI version from {url}: {ver_str}")
                return ver_str, evidence
            evidence.append(f"GLPI fingerprint observed at {url}, but exact version is concealed.")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("glpi_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied glpi_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(GLPI_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine GLPI version "
                    "(provide --version from GLPI Setup > General or package inventory)."
                ),
                "remediation": (
                    f"Upgrade GLPI to {PATCHED_SUMMARY} or later and review web-server "
                    "authentication field configuration under Setup > Authentication > Others authentication methods."
                ),
                "evidence": evidence,
            }

        parsed = parse_glpi_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(GLPI_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized GLPI version format: '{raw_version}'.",
                "remediation": f"Upgrade GLPI to {PATCHED_SUMMARY} or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_glpi_version_vulnerable(parsed)
        ver_display = format_glpi_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(GLPI_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{reason} Note: operational exposure applies when GLPI is configured "
                    "to authenticate users directly from unsecured web server variables."
                ),
                "remediation": (
                    f"Upgrade GLPI immediately to {fixed} or later. As an interim mitigation, "
                    "verify under Setup > Authentication > Others authentication methods that the "
                    "login field storage does not rely on untrusted HTTP request variables."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(GLPI_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="GLPI CVE-2026-133468 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="glpi_version", help="Override detected GLPI version (e.g. 11.0.11 or 12.0.0)")
    args = parser.parse_args()
    opts = {"glpi_version": args.glpi_version} if args.glpi_version else {}
    print(GlpiServerVarAuthAuditPlugin(args.target, opts).run_audit())
