#!/usr/bin/env python3
"""
RTMS Audit Plugin — Django ORM Lookup SQL Injection Compliance Audit
Target CVE:
  - CVE-2026-132092 (CVSS v4.0: 9.3, Critical): SQL injection in Django ORM
    `range` and `in` lookups involving aliases or key transforms containing
    percent signs.

Affected Versions:
  - Django 6.1.x prior to 6.1.4 (Fixed in 6.1.4+)
  - Django 6.0.x prior to 6.0.11 (Fixed in 6.0.11+)
  - Django 5.2.x prior to 5.2.20 (Fixed in 5.2.20+)
  - Earlier unsupported/EOL Django series (< 5.2.0) may also be affected.

Strictly read-only passive version compliance check via public HTTP metadata
or supplied Django version string.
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


DJANGO_CVES: List[str] = ["CVE-2026-132092"]


def parse_django_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Django version string into (major, minor, patch).
    Examples:
      - 'Django 6.1.3' -> (6, 1, 3)
      - 'Django/5.2.19' -> (5, 2, 19)
      - '6.0.10' -> (6, 0, 10)
    """
    if not text:
        return None

    patterns = [
        r'\bDjango[/\s:]+v?(\d+)\.(\d+)(?:\.(\d+))?\b',
        r'["\']django(?:_version)?["\']\s*:\s*["\']v?(\d+)\.(\d+)(?:\.(\d+))?["\']',
        r'^\s*v?(\d+)\.(\d+)(?:\.(\d+))?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_django_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-132092:
      - < 5.2.0: EOL/unsupported series (may be affected; upgrade to 5.2.20 / 6.0.11 / 6.1.4)
      - 5.2.0 <= v < 5.2.20: Vulnerable (fixed in 5.2.20)
      - 6.0.0 <= v < 6.0.11: Vulnerable (fixed in 6.0.11)
      - 6.1.0 <= v < 6.1.4: Vulnerable (fixed in 6.1.4)
    """
    major, minor, patch = version
    ver_str = f"{major}.{minor}.{patch}"

    if version < (5, 2, 0):
        return (
            True,
            "5.2.20 / 6.0.11 / 6.1.4",
            f"Django {ver_str} is an unsupported EOL series that may be affected by CVE-2026-132092.",
        )

    if (major, minor) == (5, 2):
        if version < (5, 2, 20):
            return (
                True,
                "5.2.20",
                f"Django {ver_str} is prior to 5.2.20 and is vulnerable to CVE-2026-132092.",
            )
        return False, "5.2.20", f"Django {ver_str} is patched (>= 5.2.20) against CVE-2026-132092."

    if (major, minor) == (6, 0):
        if version < (6, 0, 11):
            return (
                True,
                "6.0.11",
                f"Django {ver_str} is prior to 6.0.11 and is vulnerable to CVE-2026-132092.",
            )
        return False, "6.0.11", f"Django {ver_str} is patched (>= 6.0.11) against CVE-2026-132092."

    if (major, minor) == (6, 1):
        if version < (6, 1, 4):
            return (
                True,
                "6.1.4",
                f"Django {ver_str} is prior to 6.1.4 and is vulnerable to CVE-2026-132092.",
            )
        return False, "6.1.4", f"Django {ver_str} is patched (>= 6.1.4) against CVE-2026-132092."

    return False, "6.1.4", f"Django {ver_str} is outside the affected branches for CVE-2026-132092."


class DjangoAuditPlugin(BasePlugin):
    name = "django_cve_2026_132092_audit"
    description = (
        "Passive version compliance check for Django ORM range/in lookup SQL injection "
        "(CVE-2026-132092, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "django_cve_2026_132092_audit",
            "description": (
                "Passive version compliance check for Django ORM range/in lookup SQL injection "
                "(CVE-2026-132092, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-132092",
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

        for path in ("/", "/admin/login/"):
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

            combined = f"{headers_blob}\n{body}"
            if "django" in combined.lower() or "csrfmiddlewaretoken" in combined.lower():
                parsed = parse_django_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Django version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Django indicators observed on {path} (exact version not exposed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("django_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied django_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DJANGO_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Django version from HTTP responses.",
                "remediation": (
                    "Check installed Django package version (e.g. requirements.txt / pip list) "
                    "and upgrade to 5.2.20+, 6.0.11+, or 6.1.4+."
                ),
                "evidence": evidence,
            }

        parsed = parse_django_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(DJANGO_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Django version format: '{raw_version}'.",
                "remediation": "Upgrade Django to 5.2.20+, 6.0.11+, or 6.1.4+.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_django_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(DJANGO_CVES),
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade Django to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(DJANGO_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Django CVE-2026-132092 Passive Version Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="django_version", help="Override detected Django version string")
    args = parser.parse_args()
    opts = {"django_version": args.django_version} if args.django_version else {}
    print(DjangoAuditPlugin(args.target, opts).run_audit())
