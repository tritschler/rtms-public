#!/usr/bin/env python3
"""
RTMS Audit Plugin — Ghost CMS Brute-Force Protection Bypass Compliance Audit
Target CVE:
  - CVE-2026-140406 (CVSS v4.0: 9.2, Critical): Ghost from 1.0.0-alpha.8 before
    6.76.0 contains a brute-force protection bypass allowing concurrent requests
    to exceed configured attempt limits on authentication and verification flows.

Affected Versions:
  - Ghost 1.0.0-alpha.8 through < 6.76.0 (Fixed in 6.76.0+)

Strictly read-only passive version compliance check via public HTML generator
metadata, public Ghost site metadata endpoints, or supplied version string.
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


GHOST_CVES: List[str] = ["CVE-2026-140406"]


def _prerelease_key(pre: str) -> Tuple[int, Tuple]:
    """
    SemVer 2.0 prerelease ordering key:
      - Stable release (empty prerelease): (1, ())
      - Prerelease (e.g. 'alpha.8'): (0, ((1, 'alpha'), (0, 8)))
    """
    if not pre:
        return (1, ())
    parts = []
    for token in pre.lower().split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (0, tuple(parts))


def parse_ghost_version(text: str) -> Optional[Tuple[int, int, int, str]]:
    """
    Parse a Ghost CMS version string into (major, minor, patch, prerelease).
    Examples:
      - '<meta name="generator" content="Ghost 5.109">' -> (5, 109, 0, '')
      - 'Ghost 6.75.2' -> (6, 75, 2, '')
      - '1.0.0-alpha.8' -> (1, 0, 0, 'alpha.8')
      - '{"site": {"version": "6.76.0"}}' -> (6, 76, 0, '')
    """
    if not text:
        return None

    patterns = [
        r'content\s*=\s*["\']Ghost\s+v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([A-Za-z0-9.]+))?["\']',
        r'["\']version["\']\s*:\s*["\']v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([A-Za-z0-9.]+))?["\']',
        r'\bGhost[/\s:]+v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([A-Za-z0-9.]+))?\b',
        r'^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([A-Za-z0-9.]+))?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            patch = int(m.group(3) or 0)
            pre = (m.group(4) or "").strip()
            return (major, minor, patch, pre)
    return None


def _version_sort_key(ver: Tuple[int, int, int, str]) -> Tuple[int, int, int, int, Tuple]:
    major, minor, patch, pre = ver
    is_stable, pre_parts = _prerelease_key(pre)
    return (major, minor, patch, is_stable, pre_parts)


def is_ghost_version_vulnerable(version: Tuple[int, int, int, str]) -> Tuple[bool, str]:
    """
    Return (is_vulnerable, fixed_version) for CVE-2026-140406:
      - Affected: >= 1.0.0-alpha.8 and < 6.76.0
      - Fixed: 6.76.0
    """
    min_affected = _version_sort_key((1, 0, 0, "alpha.8"))
    fixed_key = _version_sort_key((6, 76, 0, ""))
    ver_key = _version_sort_key(version)
    if min_affected <= ver_key < fixed_key:
        return True, "6.76.0"
    return False, "6.76.0"


class GhostAuditPlugin(BasePlugin):
    name = "ghost_cve_2026_140406_audit"
    description = (
        "Passive version compliance check for Ghost CMS brute-force protection bypass "
        "(CVE-2026-140406, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "ghost_cve_2026_140406_audit",
            "description": (
                "Passive version compliance check for Ghost CMS brute-force protection bypass "
                "(CVE-2026-140406, CVSS 9.2)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-140406",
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
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/", "/ghost/api/admin/site/", "/ghost/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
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

            if path == "/ghost/api/admin/site/":
                try:
                    data = json.loads(body)
                    site_ver = (data.get("site") or {}).get("version")
                    if site_ver:
                        evidence.append(f"Ghost site API version extracted from {path}: {site_ver}")
                        return str(site_ver), evidence
                except Exception:
                    pass

            m_meta = re.search(
                r'<meta[^>]+name=["\']generator["\'][^>]+content=["\'](Ghost\s+[^"\']+)["\']',
                body,
                re.IGNORECASE,
            )
            if not m_meta:
                m_meta = re.search(
                    r'<meta[^>]+content=["\'](Ghost\s+[^"\']+)["\'][^>]+name=["\']generator["\']',
                    body,
                    re.IGNORECASE,
                )
            if m_meta:
                ver_str = m_meta.group(1).strip()
                evidence.append(f"Ghost generator metadata extracted from {path}: {ver_str}")
                return ver_str, evidence

            if "ghost" in (headers_blob + body).lower():
                evidence.append(f"Ghost CMS indicators observed on {path} (version metadata concealed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("ghost_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied ghost_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(GHOST_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Ghost CMS version.",
                "remediation": "Upgrade Ghost CMS to version 6.76.0 or later.",
                "evidence": evidence,
            }

        parsed = parse_ghost_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(GHOST_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Ghost version format: '{raw_version}'.",
                "remediation": "Upgrade Ghost CMS to version 6.76.0 or later.",
                "evidence": evidence,
            }

        vuln, fixed = is_ghost_version_vulnerable(parsed)
        major, minor, patch, pre = parsed
        ver_display = f"{major}.{minor}.{patch}-{pre}" if pre else f"{major}.{minor}.{patch}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(GHOST_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"Ghost CMS {ver_display} is vulnerable to CVE-2026-140406 "
                    f"(brute-force protection bypass via concurrent requests, fixed in {fixed})."
                ),
                "remediation": f"Upgrade Ghost CMS to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(GHOST_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Ghost CMS {ver_display} is not within the affected version range for CVE-2026-140406.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ghost CMS CVE-2026-140406 Passive Version Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="ghost_version", help="Override detected Ghost version string")
    args = parser.parse_args()
    opts = {"ghost_version": args.ghost_version} if args.ghost_version else {}
    print(GhostAuditPlugin(args.target, opts).run_audit())
