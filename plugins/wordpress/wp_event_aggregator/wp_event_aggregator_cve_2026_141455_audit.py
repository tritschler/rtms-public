#!/usr/bin/env python3
"""
RTMS Audit Plugin — WordPress WP Event Aggregator Remote Code Execution Compliance Audit
Target CVE:
  - CVE-2026-141455 (CVSS v3.1: 9.8, Critical): Insufficient input sanitization in
    WP Event Aggregator (wp-event-aggregator) <= 1.9.5 allowing remote code execution.

Strictly read-only passive version check via WordPress static plugin metadata.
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


def parse_wp_event_aggregator_version(text: str) -> Optional[Tuple[int, int, int]]:
    """Parse a WP Event Aggregator version string (e.g. '1.9.5', '1.9.6') into (major, minor, patch)."""
    if not text:
        return None
    patterns = [
        r"/wp-content/plugins/wp-event-aggregator/[^\"'\s>]+?\?ver=(\d+)\.(\d+)(?:\.(\d+))?",
        r"(?:Stable\s+tag|Version)\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_wp_event_aggregator_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str]:
    """Return (is_vulnerable, fixed_version) for CVE-2026-141455 (<= 1.9.5)."""
    if version <= (1, 9, 5):
        return True, "1.9.6"
    return False, "1.9.6"


class WPEventAggregatorAuditPlugin(BasePlugin):
    name = "wp_event_aggregator_cve_2026_141455_audit"
    description = (
        "Passive version check for WordPress WP Event Aggregator remote code execution "
        "(CVE-2026-141455, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "wp_event_aggregator_cve_2026_141455_audit",
            "description": (
                "Passive version check for WordPress WP Event Aggregator remote code execution "
                "(CVE-2026-141455, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-141455",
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
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/wp-content/plugins/wp-event-aggregator/readme.txt", "/"):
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

            if path == "/" and "wp-event-aggregator" not in body.lower():
                continue
            parsed = parse_wp_event_aggregator_version(body)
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
                "cve": ["CVE-2026-141455"],
                "severity": "INFO",
                "finding": "Could not passively determine WP Event Aggregator plugin version.",
                "remediation": "Ensure WP Event Aggregator (wp-event-aggregator) is updated to 1.9.6 or later.",
                "evidence": evidence,
            }

        parsed = parse_wp_event_aggregator_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": ["CVE-2026-141455"],
                "severity": "INFO",
                "finding": f"Unrecognized WP Event Aggregator version format: '{raw_version}'.",
                "remediation": "Update WP Event Aggregator to 1.9.6 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_wp_event_aggregator_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": ["CVE-2026-141455"],
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"WP Event Aggregator {ver_display} is vulnerable to CVE-2026-141455 "
                    f"(<= 1.9.5, insufficient input sanitization)."
                ),
                "remediation": f"Upgrade WP Event Aggregator to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": ["CVE-2026-141455"],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"WP Event Aggregator {ver_display} is at or above patched version {fixed}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="WordPress WP Event Aggregator CVE-2026-141455 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="plugin_version", help="Override detected version string")
    args = parser.parse_args()
    opts = {"plugin_version": args.plugin_version} if args.plugin_version else {}
    print(WPEventAggregatorAuditPlugin(args.target, opts).run_audit())
