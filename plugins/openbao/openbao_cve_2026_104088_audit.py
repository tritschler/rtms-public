#!/usr/bin/env python3
"""
RTMS Audit Plugin — OpenBao Inline Authentication / Workflow Operation Validation Audit
Target CVE:
  - CVE-2026-104088 (CVSS v4.0: 9.2, Critical): OpenBao prior to 2.6.2 did not
    validate operation types on non-HTTP requests created through inline
    authentication or workflows, allowing certain internal operations to issue
    policy-bearing tokens.

Affected Versions:
  - OpenBao < 2.6.2 (Fixed in 2.6.2)

Strictly read-only passive version compliance check via OpenBao's standard
unauthenticated health / seal-status endpoints (default port 8200) or supplied
version string. Does NOT attempt authentication or modify state.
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


OPENBAO_CVES: List[str] = ["CVE-2026-104088"]
FIXED_VERSION: Tuple[int, int, int] = (2, 6, 2)
FIXED_VERSION_STR = "2.6.2"


def parse_openbao_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an OpenBao semantic version string into (major, minor, patch).
    Examples:
      - '2.6.1' -> (2, 6, 1)
      - 'v2.6.2' -> (2, 6, 2)
      - 'OpenBao v2.5.0' -> (2, 5, 0)
      - '{"initialized":true,"sealed":false,"version":"2.6.1"}' -> (2, 6, 1)
      - '2.6.0-beta20260101' -> (2, 6, 0)
    """
    if not text:
        return None

    clean = text.strip()
    try:
        parsed_json = json.loads(clean)
        if isinstance(parsed_json, dict) and isinstance(parsed_json.get("version"), str):
            m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", parsed_json["version"])
            if m:
                return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except Exception:
        pass

    patterns = [
        r'["\'](?:openbao_version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?["\']',
        r"openbao[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_openbao_version_vulnerable(version: Tuple[int, int, int]) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-104088:
      - < 2.6.2 -> Vulnerable (fixed in 2.6.2)
      - >= 2.6.2 -> Compliant
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    if version < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"OpenBao {ver_str} (< {FIXED_VERSION_STR}) is vulnerable to CVE-2026-104088 "
                f"(unvalidated operation type on inline authentication / workflow requests)."
            ),
        )
    return (
        False,
        FIXED_VERSION_STR,
        f"OpenBao {ver_str} is at or above patched version {FIXED_VERSION_STR} (compliant for CVE-2026-104088).",
    )


class OpenBaoAuditPlugin(BasePlugin):
    name = "openbao_cve_2026_104088_audit"
    description = (
        "Passive version compliance check for OpenBao inline authentication and "
        "workflow request validation vulnerability (CVE-2026-104088, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "openbao_cve_2026_104088_audit",
            "description": (
                "Passive version compliance check for OpenBao inline authentication and "
                "workflow request validation vulnerability (CVE-2026-104088, CVSS 9.2)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-104088",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8200))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        # /v1/sys/health returns JSON with "version" even on HTTP 429/472/473/501/503 (standby/sealed/uninitialized)
        for path in ("/v1/sys/health", "/v1/sys/seal-status", "/ui/"):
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
                if e.code in (429, 472, 473, 501, 503):
                    if e.headers:
                        headers_blob = "\n".join(f"{k}: {v}" for k, v in e.headers.items())
                    try:
                        body = e.read(65536).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                else:
                    evidence.append(f"HTTP probe {url} returned status {e.code}")
                    continue
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            lower_combined = combined.lower()
            is_health_json = (
                path in ("/v1/sys/health", "/v1/sys/seal-status")
                and '"initialized"' in lower_combined
                and '"sealed"' in lower_combined
                and "hashicorp" not in lower_combined
            )
            if "openbao" in lower_combined or is_health_json:
                evidence.append(f"OpenBao service indicators detected on {path}")
                parsed = parse_openbao_version(body) or parse_openbao_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"OpenBao version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("openbao_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied openbao_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(OPENBAO_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine OpenBao version.",
                "remediation": (
                    f"Verify the deployed OpenBao version (`bao version` or GET /v1/sys/health) "
                    f"and upgrade to OpenBao {FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_openbao_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(OPENBAO_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized OpenBao version format: '{raw_version}'.",
                "remediation": f"Upgrade OpenBao to version {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_openbao_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(OPENBAO_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade OpenBao to version {fixed} or later immediately, review inline "
                    "authentication and workflow configurations, and audit recently issued tokens."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(OPENBAO_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OpenBao CVE-2026-104088 Passive Version Audit")
    parser.add_argument(
        "--target", required=True, help="Target OpenBao URL or hostname (default port 8200)"
    )
    parser.add_argument(
        "--version", dest="openbao_version", help="Override detected OpenBao version (e.g. 2.6.1)"
    )
    args = parser.parse_args()
    opts = {"openbao_version": args.openbao_version} if args.openbao_version else {}
    print(OpenBaoAuditPlugin(args.target, opts).run_audit())
