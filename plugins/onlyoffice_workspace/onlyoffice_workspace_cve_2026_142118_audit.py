#!/usr/bin/env python3
"""
RTMS Audit Plugin — ONLYOFFICE Workspace Auth Token & ViewState Integrity Audit
Target CVEs:
  - CVE-2026-142118 (CVSS v3.1: 9.8, Critical): ONLYOFFICE Workspace 12.8.0 and
    earlier use a shared default key to sign authentication tokens.
  - CVE-2026-142119 (CVSS v3.1: 9.8, Critical): ONLYOFFICE Workspace 12.8 and
    earlier running on Mono do not validate ViewState integrity on the affected
    authentication page.

Affected Versions:
  - ONLYOFFICE Workspace <= 12.8.0 (1.0 through 12.8.0)

Fixed / Recommended Versions:
  - ONLYOFFICE Workspace > 12.8.0 (12.8.1+); rotate machineKey / token signing
    secrets on existing deployments.

Strictly read-only passive version compliance check via public ONLYOFFICE
Workspace HTTP(S) endpoints (/api/2.0/capabilities, /api/2.0/settings/version/build,
/Auth.aspx, /) or supplied version string. Does NOT forge tokens or submit
modified ViewState data.
"""

import argparse
import json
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


ONLYOFFICE_CVES: List[str] = ["CVE-2026-142118", "CVE-2026-142119"]
MAX_AFFECTED_VERSION: Tuple[int, int, int] = (12, 8, 0)
RECOMMENDED_FIXED_VERSION = "12.8.1"


def parse_onlyoffice_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an ONLYOFFICE Workspace version string into (major, minor, patch).
    Examples:
      - '12.8.0' -> (12, 8, 0)
      - '12.7.1.1942' -> (12, 7, 1)
      - 'ONLYOFFICE Workspace 12.8' -> (12, 8, 0)
      - '{"response":{"communityServer":"12.8.0.1942"}}' -> (12, 8, 0)
      - 'X-OnlyOffice-Version: 12.8.1' -> (12, 8, 1)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            candidates = [data]
            if isinstance(data.get("response"), dict):
                candidates.insert(0, data["response"])
            for obj in candidates:
                for key in ("communityServer", "workspaceVersion", "buildVersion", "version"):
                    val = obj.get(key)
                    if isinstance(val, str):
                        m = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", val)
                        if m:
                            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    except Exception:
        pass

    patterns = [
        r'["\'](?:communityServer|workspaceVersion|buildVersion|onlyofficeVersion)["\']\s*:\s*["\']v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)?["\']',
        r"x-onlyoffice-version\s*:\s*v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"onlyoffice(?:\s+(?:workspace|community\s+server))?[\s/:_-]+v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"[?&]ver=(?:v)?(\d+)\.(\d+)(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.\d+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def is_onlyoffice_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-142118 & CVE-2026-142119:
      - 1.0.0 <= version <= 12.8.0 -> Vulnerable
      - > 12.8.0 -> Compliant
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    if (1, 0, 0) <= version <= MAX_AFFECTED_VERSION:
        return (
            True,
            RECOMMENDED_FIXED_VERSION,
            (
                f"ONLYOFFICE Workspace {ver_str} (<= 12.8.0) is vulnerable to "
                f"CVE-2026-142118 (shared default token signing key) and "
                f"CVE-2026-142119 (missing ViewState integrity validation on Mono)."
            ),
        )
    return (
        False,
        RECOMMENDED_FIXED_VERSION,
        (
            f"ONLYOFFICE Workspace {ver_str} is above the affected <= 12.8.0 range "
            f"(compliant for CVE-2026-142118 / CVE-2026-142119)."
        ),
    )


class OnlyOfficeWorkspaceAuditPlugin(BasePlugin):
    name = "onlyoffice_workspace_cve_2026_142118_audit"
    description = (
        "Passive version compliance check for ONLYOFFICE Workspace shared default "
        "token signing key and ViewState integrity flaws (CVE-2026-142118 / CVE-2026-142119, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "onlyoffice_workspace_cve_2026_142118_audit",
            "description": (
                "Passive version compliance check for ONLYOFFICE Workspace shared default "
                "token signing key and ViewState integrity flaws (CVE-2026-142118 / CVE-2026-142119, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-142118, CVE-2026-142119",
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

        for path in (
            "/api/2.0/settings/version/build",
            "/api/2.0/capabilities",
            "/Auth.aspx",
            "/",
        ):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json,text/html,*/*",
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
                "onlyoffice" in lower_combined
                or "communityserver" in lower_combined
                or "asc.portal" in lower_combined
                or "teamlab" in lower_combined
            ):
                evidence.append(f"ONLYOFFICE Workspace indicators detected on {path}")
                parsed = parse_onlyoffice_version(body) or parse_onlyoffice_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"ONLYOFFICE Workspace version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("onlyoffice_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied onlyoffice_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ONLYOFFICE_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine ONLYOFFICE Workspace version.",
                "remediation": (
                    "Verify the ONLYOFFICE Workspace Community Server version locally, upgrade "
                    "above 12.8.0 (12.8.1+), rotate default token signing / machineKey secrets, "
                    "and enforce ViewState MAC validation."
                ),
                "evidence": evidence,
            }

        parsed = parse_onlyoffice_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ONLYOFFICE_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized ONLYOFFICE Workspace version format: '{raw_version}'.",
                "remediation": (
                    f"Upgrade ONLYOFFICE Workspace beyond 12.8.0 ({RECOMMENDED_FIXED_VERSION}+) "
                    "and rotate default signing keys."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_onlyoffice_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(ONLYOFFICE_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade ONLYOFFICE Workspace beyond 12.8.0 ({fixed}+) immediately, replace "
                    "any default shared signing keys (core.machinekey / web.config machineKey), "
                    "enable ViewState MAC validation on Mono, and invalidate active sessions."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ONLYOFFICE_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required; ensure unique non-default signing keys remain configured.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="ONLYOFFICE Workspace CVE-2026-142118 / CVE-2026-142119 Passive Version Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target ONLYOFFICE Workspace URL or hostname"
    )
    parser.add_argument(
        "--version",
        dest="onlyoffice_version",
        help="Override detected ONLYOFFICE Workspace version (e.g. 12.8.0)",
    )
    args = parser.parse_args()
    opts = {"onlyoffice_version": args.onlyoffice_version} if args.onlyoffice_version else {}
    print(OnlyOfficeWorkspaceAuditPlugin(args.target, opts).run_audit())
