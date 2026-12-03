#!/usr/bin/env python3
"""
RTMS Audit Plugin — Spring Boot Security Matcher & Cloud Foundry Actuator Compliance Audit
Target CVEs:
  - CVE-2026-59411 (CVSS v3.1: 9.1, Critical): When a Servlet-based web application
    using Actuator is deployed to Cloud Foundry, Spring Boot's default web security
    is disabled (3.5.x < 3.5.18, 4.0.x < 4.0.9.1 / 4.0.10, 4.1.x < 4.1.2.1 / 4.1.3).
  - CVE-2026-59414 (CVSS v3.1: 9.1, Critical): Request matchers created by
    EndpointRequest and PathRequest may not correctly handle paths with trailing
    slashes (< 2.7.36, 3.0.x–3.4.x < 3.4.19, 3.5.x < 3.5.18, 4.0.x < 4.0.9.1 / 4.0.10,
    4.1.x < 4.1.2.1 / 4.1.3).

Strictly read-only passive version compliance check via Actuator metadata endpoints
(/actuator/info, /info) or supplied Spring Boot version string.
"""

import argparse
import json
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


SPRING_BOOT_CVES: List[str] = ["CVE-2026-59411", "CVE-2026-59414"]


def parse_spring_boot_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse a Spring Boot version string into a 4-tuple (major, minor, patch, hotfix).
    Examples:
      - '3.5.17' -> (3, 5, 17, 0)
      - '4.0.9.1' -> (4, 0, 9, 1)
      - 'Spring Boot 4.1.2' -> (4, 1, 2, 0)
      - '{"springBootVersion": "3.4.18"}' -> (3, 4, 18, 0)
    """
    if not text:
        return None

    patterns = [
        r'(?:spring[_\-\s]*boot(?:[_\-\s]*version)?|springBootVersion)["\'=:\s]+v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?',
        r'^\s*v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?(?:[.-](?:RELEASE|SNAPSHOT|FINAL|M\d+|RC\d+))?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4) or 0),
            )
    return None


def is_spring_boot_version_vulnerable(
    version: Tuple[int, int, int, int]
) -> Tuple[bool, str, List[str]]:
    """
    Return (is_vulnerable, fixed_version, matching_cves) for CVE-2026-59411 and CVE-2026-59414:
      - < 2.7.36: CVE-2026-59414 (fixed in 2.7.36)
      - 3.0.0 <= v < 3.4.19: CVE-2026-59414 (fixed in 3.4.19)
      - 3.5.0 <= v < 3.5.18: CVE-2026-59411, CVE-2026-59414 (fixed in 3.5.18)
      - 4.0.0 <= v < 4.0.9.1: CVE-2026-59411, CVE-2026-59414 (fixed in 4.0.9.1 / 4.0.10)
      - 4.1.0 <= v < 4.1.2.1: CVE-2026-59411, CVE-2026-59414 (fixed in 4.1.2.1 / 4.1.3)
    """
    major, minor, _, _ = version

    if version < (2, 7, 36, 0):
        return True, "2.7.36", ["CVE-2026-59414"]

    if (2, 7, 36, 0) <= version < (3, 0, 0, 0):
        return False, "2.7.36", []

    if (3, 0, 0, 0) <= version < (3, 4, 19, 0):
        return True, "3.4.19", ["CVE-2026-59414"]

    if (3, 4, 19, 0) <= version < (3, 5, 0, 0):
        return False, "3.4.19", []

    if (3, 5, 0, 0) <= version < (3, 5, 18, 0):
        return True, "3.5.18", ["CVE-2026-59411", "CVE-2026-59414"]

    if (3, 5, 18, 0) <= version < (4, 0, 0, 0):
        return False, "3.5.18", []

    if (major, minor) == (4, 0):
        if version < (4, 0, 9, 1):
            return True, "4.0.10 (or 4.0.9.1 commercial)", ["CVE-2026-59411", "CVE-2026-59414"]
        return False, "4.0.10 (or 4.0.9.1 commercial)", []

    if (major, minor) == (4, 1):
        if version < (4, 1, 2, 1):
            return True, "4.1.3 (or 4.1.2.1 commercial)", ["CVE-2026-59411", "CVE-2026-59414"]
        return False, "4.1.3 (or 4.1.2.1 commercial)", []

    return False, "4.1.3", []


class SpringBootAuditPlugin(BasePlugin):
    name = "spring_boot_cve_2026_59411_audit"
    description = (
        "Passive version compliance check for Spring Boot Actuator Cloud Foundry security "
        "and EndpointRequest/PathRequest trailing slash matching (CVE-2026-59411 / CVE-2026-59414, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "spring_boot_cve_2026_59411_audit",
            "description": (
                "Passive version compliance check for Spring Boot Actuator Cloud Foundry security "
                "and EndpointRequest/PathRequest trailing slash matching (CVE-2026-59411 / CVE-2026-59414, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-59411, CVE-2026-59414",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8080))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/actuator/info", "/info", "/actuator"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/plain, */*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    sb_ver = (
                        data.get("springBootVersion")
                        or (data.get("spring") or {}).get("boot", {}).get("version")
                        if isinstance(data.get("spring"), dict)
                        else None
                    )
                    if sb_ver:
                        parsed = parse_spring_boot_version(str(sb_ver))
                        if parsed:
                            ver_str = self._format_ver(parsed)
                            evidence.append(f"Spring Boot version extracted from JSON at {path}: {ver_str}")
                            return ver_str, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            if "spring" in combined.lower() or "actuator" in combined.lower():
                parsed = parse_spring_boot_version(combined)
                if parsed:
                    ver_str = self._format_ver(parsed)
                    evidence.append(f"Spring Boot version extracted from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Spring Boot Actuator indicators observed on {path} (version not disclosed)")

        return None, evidence

    @staticmethod
    def _format_ver(ver: Tuple[int, int, int, int]) -> str:
        major, minor, patch, hotfix = ver
        return f"{major}.{minor}.{patch}.{hotfix}" if hotfix else f"{major}.{minor}.{patch}"

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("spring_boot_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied spring_boot_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SPRING_BOOT_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Spring Boot version from public metadata.",
                "remediation": (
                    "Verify Spring Boot dependency version in build manifests (pom.xml / build.gradle) "
                    "and upgrade to >= 2.7.36, 3.4.19, 3.5.18, 4.0.10 (4.0.9.1), or 4.1.3 (4.1.2.1)."
                ),
                "evidence": evidence,
            }

        parsed = parse_spring_boot_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SPRING_BOOT_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Spring Boot version format: '{raw_version}'.",
                "remediation": "Upgrade Spring Boot to a patched release (3.4.19+, 3.5.18+, 4.0.10+, or 4.1.3+).",
                "evidence": evidence,
            }

        vuln, fixed, matched_cves = is_spring_boot_version_vulnerable(parsed)
        ver_display = self._format_ver(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Spring Boot {ver_display} is affected by {', '.join(matched_cves)} "
                    f"(patched in {fixed})."
                ),
                "remediation": f"Upgrade Spring Boot to version {fixed} or later.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SPRING_BOOT_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Spring Boot {ver_display} is compliant against CVE-2026-59411 and CVE-2026-59414.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Spring Boot CVE-2026-59411 / CVE-2026-59414 Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="spring_boot_version", help="Override detected Spring Boot version string")
    args = parser.parse_args()
    opts = {"spring_boot_version": args.spring_boot_version} if args.spring_boot_version else {}
    print(SpringBootAuditPlugin(args.target, opts).run_audit())
