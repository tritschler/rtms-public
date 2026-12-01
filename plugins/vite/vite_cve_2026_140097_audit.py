#!/usr/bin/env python3
"""
RTMS Audit Plugin — Vite & vite-plus Dev Server Virtual Module Escaping Audit
Target CVE:
  - CVE-2026-140097 (CVSS 9.1, Critical): Improper escaping of request-derived virtual
    module identifiers in network-exposed Vite development servers:
      * vite: >= 4.0.0, < 6.4.6 | >= 7.0.0, < 7.3.8 | >= 8.0.0, < 8.1.7
              | >= 8.2.0, < 8.2.5 | >= 8.3.0, < 8.3.7
      * vite-plus: < 1.5.1

Strictly read-only passive version check via /@vite/client metadata or supplied version string.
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
        def __init__(self, target: str, options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


def parse_vite_version(
    text: str, explicit_package: Optional[str] = None
) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """
    Parse a Vite or vite-plus version string into (package_name, (major, minor, patch)).
    Package name is 'vite' or 'vite-plus'.
    """
    if not text:
        return None

    low = text.lower()
    pkg = (explicit_package or "").strip().lower() or None
    if pkg in ("vite_plus", "viteplus"):
        pkg = "vite-plus"
    elif pkg not in ("vite", "vite-plus", None):
        return None

    if not pkg:
        pkg = "vite-plus" if ("vite-plus" in low or "vite_plus" in low) else "vite"

    patterns = [
        r"(?:vite[-_]?plus|vite)[\"'/@:\s]+v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return pkg, (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_vite_version_vulnerable(
    package: str, version: Tuple[int, int, int]
) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-140097:
      - vite-plus: < 1.5.1 (fixed 1.5.1)
      - vite:
          * 4.0.0 <= v < 6.4.6 (fixed 6.4.6)
          * 7.0.0 <= v < 7.3.8 (fixed 7.3.8)
          * 8.0.0 <= v < 8.1.7 (fixed 8.1.7)
          * 8.2.0 <= v < 8.2.5 (fixed 8.2.5)
          * 8.3.0 <= v < 8.3.7 (fixed 8.3.7)
    """
    if package == "vite-plus":
        if version < (1, 5, 1):
            return True, "1.5.1"
        return False, "1.5.1"

    if (4, 0, 0) <= version < (6, 4, 6):
        return True, "6.4.6"
    if (7, 0, 0) <= version < (7, 3, 8):
        return True, "7.3.8"
    if (8, 0, 0) <= version < (8, 1, 7):
        return True, "8.1.7"
    if (8, 2, 0) <= version < (8, 2, 5):
        return True, "8.2.5"
    if (8, 3, 0) <= version < (8, 3, 7):
        return True, "8.3.7"

    if version[0] == 7:
        return False, "7.3.8"
    if version[:2] == (8, 3):
        return False, "8.3.7"
    if version[:2] == (8, 2):
        return False, "8.2.5"
    if version[0] == 8:
        return False, "8.1.7"
    return False, "6.4.6"


class ViteAuditPlugin(BasePlugin):
    name = "vite_cve_2026_140097_audit"
    description = (
        "Passive version check for Vite and vite-plus dev server virtual module escaping flaw "
        "(CVE-2026-140097, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "vite_cve_2026_140097_audit",
            "description": (
                "Passive version check for Vite and vite-plus dev server virtual module escaping flaw "
                "(CVE-2026-140097, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-140097",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 5173))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/@vite/client", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path == "/@vite/client" and ("vite" in body.lower() or "createhotcontext" in body.lower()):
                evidence.append(f"Network-exposed Vite dev server detected at {path}")

            m = re.search(r"(vite[-_]?plus|vite)[/@\s]+v?(\d+\.\d+\.\d+)", headers_blob + "\n" + body, re.IGNORECASE)
            if m:
                ver_str = f"{m.group(1)} {m.group(2)}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("vite_version") or self.options.get("version")
        explicit_package = self.options.get("package")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied vite_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-140097"],
                "severity": "INFO",
                "finding": "Could not passively determine Vite / vite-plus version.",
                "remediation": (
                    "Upgrade Vite to 6.4.6+, 7.3.8+, 8.1.7+, 8.2.5+, or 8.3.7+ (vite-plus to 1.5.1+) "
                    "and avoid exposing dev servers to untrusted networks."
                ),
                "evidence": evidence,
            }

        parsed = parse_vite_version(str(raw_version), explicit_package=explicit_package)
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-140097"],
                "severity": "INFO",
                "finding": f"Unrecognized Vite version format: '{raw_version}'.",
                "remediation": "Upgrade Vite to a patched release (6.4.6+, 7.3.8+, 8.1.7+, 8.2.5+, 8.3.7+) or vite-plus 1.5.1+.",
                "evidence": evidence,
            }

        pkg, ver_tuple = parsed
        vuln, fixed = is_vite_version_vulnerable(pkg, ver_tuple)
        ver_display = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-140097"],
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_package": pkg,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{pkg} {ver_display} is vulnerable to CVE-2026-140097 "
                    f"(virtual module identifier escaping flaw in exposed dev server)."
                ),
                "remediation": f"Upgrade {pkg} to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-140097"],
            "severity": "NONE",
            "detected_package": pkg,
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"{pkg} {ver_display} is not within the affected version ranges for CVE-2026-140097.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vite & vite-plus CVE-2026-140097 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname (default port 5173)")
    parser.add_argument("--version", dest="vite_version", help="Override detected Vite version string")
    parser.add_argument("--package", choices=["vite", "vite-plus"], help="Explicit package name")
    args = parser.parse_args()
    opts: Dict = {}
    if args.vite_version:
        opts["vite_version"] = args.vite_version
    if args.package:
        opts["package"] = args.package
    print(ViteAuditPlugin(args.target, opts).run_audit())
