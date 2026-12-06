#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress WooCommerce Multilingual & Multicurrency Code Injection Audit
Target CVE:
  - CVE-2026-141060 (CVSS v3.1: 9.4, Critical): Improper Control of Generation of Code
    ('Code Injection') in OnTheGoSystems WooCommerce Multilingual & Multicurrency
    (`woocommerce-multilingual`) prior to version 5.9.2.

Strictly read-only passive version check via WordPress static plugin metadata
(readme.txt, changelog.txt, or HTML asset query strings).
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


def parse_wp_woocommerce_multilingual_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a WooCommerce Multilingual & Multicurrency version string into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/woocommerce-multilingual/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_woocommerce_multilingual_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-141060 (< 5.9.2)."""
    if version < (5, 9, 2):
        return True, "5.9.2"
    return False, "5.9.2"


class WPWooCommerceMultilingualAuditPlugin(BasePlugin):
    name = "wp_woocommerce_multilingual_cve_2026_141060_audit"
    description = (
        "Passive version check for WordPress WooCommerce Multilingual & Multicurrency "
        "code injection vulnerability (CVE-2026-141060, CVSS 9.4)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "wp_woocommerce_multilingual_cve_2026_141060_audit",
            "description": (
                "Passive version check for WordPress WooCommerce Multilingual & Multicurrency "
                "code injection vulnerability (CVE-2026-141060, CVSS 9.4)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-141060",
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

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/wp-content/plugins/woocommerce-multilingual/readme.txt", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if path == "/" and "woocommerce-multilingual" not in body.lower():
                continue
            parsed = parse_wp_woocommerce_multilingual_version(body)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Version extracted from {path}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("plugin_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied plugin_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-141060"],
                "severity": "INFO",
                "finding": "Could not passively determine WooCommerce Multilingual & Multicurrency version.",
                "remediation": (
                    "Ensure WooCommerce Multilingual & Multicurrency (woocommerce-multilingual) "
                    "is updated to 5.9.2 or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_wp_woocommerce_multilingual_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-141060"],
                "severity": "INFO",
                "finding": f"Unrecognized WooCommerce Multilingual & Multicurrency version format: '{raw_version}'.",
                "remediation": "Update WooCommerce Multilingual & Multicurrency to 5.9.2 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_woocommerce_multilingual_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-141060"],
                "severity": "CRITICAL",
                "cvss": 9.4,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"WooCommerce Multilingual & Multicurrency {ver_display} is vulnerable to "
                    f"CVE-2026-141060 (< 5.9.2, code injection)."
                ),
                "remediation": (
                    f"Upgrade WooCommerce Multilingual & Multicurrency to version {fixed} or later immediately."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-141060"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": (
                f"WooCommerce Multilingual & Multicurrency {ver_display} is at or above patched version {fixed}."
            ),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="WordPress WooCommerce Multilingual & Multicurrency CVE-2026-141060 Passive Audit"
    )
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="plugin_version", help="Override detected version string")
    args = parser.parse_args()
    opts = {"plugin_version": args.plugin_version} if args.plugin_version else {}
    print(WPWooCommerceMultilingualAuditPlugin(args.target, opts).run_audit())
