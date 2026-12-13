#!/usr/bin/env python3
"""
RTMS Audit Plugin — Incus Daemon Multi-CVE Critical Compliance Audit
Target CVEs (20 Critical CVEs, CVSS v4.0: 9.0–9.4):
  - Fixed in Incus 7.7.0+ (18 CVEs affecting < 7.7.0):
      * CVE-2026-150314 (CVSS 9.4): Privilege escalation via environment handling
      * CVE-2026-150319 (CVSS 9.4): Privilege escalation via filesystem stream import
      * CVE-2026-150320 (CVSS 9.4): Privilege escalation via device node handling
      * CVE-2026-150331 (CVSS 9.0): Information disclosure in API responses and artifacts
      * CVE-2026-150333 (CVSS 9.0): Authorization bypass in instance/snapshot/image operations
      * CVE-2026-150334 (CVSS 9.0): Authorization bypass in storage/backup/bucket API paths
      * CVE-2026-150336 (CVSS 9.4): Unsafe library loading in file API and SFTP helper
      * CVE-2026-150337 (CVSS 9.3): Improper trust of user-controlled resources in incusd
      * CVE-2026-150338 (CVSS 9.4): Configuration injection bypassing project restrictions
      * CVE-2026-150339 (CVSS 9.4): Host isolation bypass / path traversal in device handling
      * CVE-2026-150340 (CVSS 9.4): Path traversal and symlink following in storage/backup flows
      * CVE-2026-150341 (CVSS 9.2): OIDC JWT authentication bypass when audience is unset
      * CVE-2026-150342 (CVSS 9.4): TLS client certificate trust validation flaws
      * CVE-2026-150346 (CVSS 9.4): Missing enforcement of block.create_options restriction
      * CVE-2026-150350 (CVSS 9.4): Authorization bypass in instance backup volume import
      * CVE-2026-150681 (CVSS 9.0): Project restriction bypass in AllowProfileUpdate/allowInstanceUpdate
      * CVE-2026-150683 (CVSS 9.4): Authentication bypass via forwarded cluster request headers
      * CVE-2026-150684 (CVSS 9.4): Privilege escalation bypassing project restrictions for CA-issued clients
  - Fixed in Incus 7.7.0+ (1 CVE affecting 7.3.0 to < 7.7.0):
      * CVE-2026-150682 (CVSS 9.0): Authorization bypass in Router.isRestrictedTLS certificate cache check
  - Fixed in Incus 6.0.8+ (6.0 LTS branch, 1 CVE):
      * CVE-2026-150315 (CVSS 9.4): Configuration injection in instance configuration keys/values
        (affects Incus 6.0.0 before 6.0.8)

Context & Relevance:
  Incus is a widely deployed Linux system container and virtual machine manager
  (community successor to LXD) powering multi-tenant infrastructure and private clouds.
  Because `incusd` manages privileged host isolation boundaries, storage pools, and
  TLS/OIDC API access, a single passive version check against the `/1.0` endpoint
  rapidly identifies unpatched hosts exposed to this 20-CVE critical advisory bundle.

Strictly read-only passive version check via Incus `/1.0` metadata endpoint or
supplied version string. Does NOT authenticate, modify instances, or send payloads.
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


INCUS_7_7_CVES: List[str] = [
    "CVE-2026-150314",
    "CVE-2026-150319",
    "CVE-2026-150320",
    "CVE-2026-150331",
    "CVE-2026-150333",
    "CVE-2026-150334",
    "CVE-2026-150336",
    "CVE-2026-150337",
    "CVE-2026-150338",
    "CVE-2026-150339",
    "CVE-2026-150340",
    "CVE-2026-150341",
    "CVE-2026-150342",
    "CVE-2026-150346",
    "CVE-2026-150350",
    "CVE-2026-150681",
    "CVE-2026-150683",
    "CVE-2026-150684",
]
INCUS_7_3_TO_7_7_CVES: List[str] = ["CVE-2026-150682"]
INCUS_LTS_6_0_CVES: List[str] = ["CVE-2026-150315"]
INCUS_ALL_CVES: List[str] = sorted(INCUS_7_7_CVES + INCUS_7_3_TO_7_7_CVES + INCUS_LTS_6_0_CVES)

MIN_7_3_VERSION: Tuple[int, int, int] = (7, 3, 0)
FIXED_MAIN_VERSION: Tuple[int, int, int] = (7, 7, 0)
FIXED_LTS_VERSION: Tuple[int, int, int] = (6, 0, 8)


def parse_incus_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Incus version string into (major, minor, patch).
    Examples:
      - '7.6.0' -> (7, 6, 0)
      - '7.6' -> (7, 6, 0)
      - '6.0.7' -> (6, 0, 7)
      - 'Incus 7.7.0' -> (7, 7, 0)
      - '{"metadata":{"environment":{"server":"incus","server_version":"6.0.7"}}}' -> (6, 0, 7)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r'"server_version"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][A-Za-z0-9._-]+)?"',
        r"\b(?:incus|incusd)[\s/_-]+v?(\d+)\.(\d+)(?:\.(\d+))?\b",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def evaluate_incus_version(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate an Incus version tuple against the 20 critical CVEs.
    Returns (is_vulnerable, matched_cves, fixed_version_str, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    matched: List[str] = []

    if fixed_override:
        fixed_str = f"{fixed_override[0]}.{fixed_override[1]}.{fixed_override[2]}"
        if version < fixed_override:
            matched = list(INCUS_7_7_CVES)
            if (6, 0, 0) <= version < FIXED_LTS_VERSION:
                matched.extend(INCUS_LTS_6_0_CVES)
            if MIN_7_3_VERSION <= version < FIXED_MAIN_VERSION:
                matched.extend(INCUS_7_3_TO_7_7_CVES)
            matched = sorted(set(matched))
            return (
                True,
                matched,
                fixed_str,
                f"Incus {ver_str} is below supplied patched threshold {fixed_str} ({len(matched)} critical CVEs).",
            )
        return (
            False,
            [],
            fixed_str,
            f"Incus {ver_str} is at or above supplied patched threshold {fixed_str}.",
        )

    if (6, 0, 0) <= version < FIXED_LTS_VERSION:
        matched.extend(INCUS_LTS_6_0_CVES)
    if MIN_7_3_VERSION <= version < FIXED_MAIN_VERSION:
        matched.extend(INCUS_7_3_TO_7_7_CVES)
    if version < FIXED_MAIN_VERSION:
        matched.extend(INCUS_7_7_CVES)

    matched = sorted(set(matched))
    if matched:
        if version[0] == 6 and version[1] == 0 and version < FIXED_LTS_VERSION:
            fixed_str = "7.7.0 (or 6.0.8+ LTS backport)"
        else:
            fixed_str = "7.7.0"
        return (
            True,
            matched,
            fixed_str,
            (
                f"Incus {ver_str} matches {len(matched)} critical NVD CVEs "
                f"(CVSS v4.0 up to 9.4; fixed in {fixed_str})."
            ),
        )

    return (
        False,
        [],
        "7.7.0",
        f"Incus {ver_str} is at or above patched version 7.7.0.",
    )


class IncusAuditPlugin(BasePlugin):
    name = "incus_cve_2026_150314_audit"
    description = (
        "Passive version compliance check for Incus 20-CVE critical privilege escalation, "
        "isolation escape, and auth bypass advisory bundle (CVE-2026-150314 through CVE-2026-150684, CVSS 9.4)"
    )
    author = "RTMS Security Team"
    version = "1.1.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "incus_cve_2026_150314_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(INCUS_ALL_CVES),
            "version": "1.1.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively query Incus `/1.0` metadata endpoint for `server_version`."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = f"{base_url}/1.0"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read(65536).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            try:
                body = e.read(65536).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            evidence.append(f"HTTP {e.code} returned from {url}")
        except Exception as e:
            evidence.append(f"Passive HTTP GET {url} failed: {e}")
            return None, evidence

        if not body:
            return None, evidence

        try:
            payload = json.loads(body)
            env = payload.get("metadata", {}).get("environment", {}) if isinstance(payload, dict) else {}
            server_name = str(env.get("server", "")).lower()
            server_ver = env.get("server_version")
            if server_name and server_name != "incus":
                evidence.append(f"Endpoint {url} reports server '{server_name}' (not Incus).")
                return None, evidence
            if server_ver:
                evidence.append(f"Incus server_version extracted from {url}: {server_ver}")
                return str(server_ver), evidence
        except Exception:
            pass

        if "incus" in body.lower():
            parsed = parse_incus_version(body)
            if parsed:
                ver = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Incus version extracted from {url}: {ver}")
                return ver, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("incus_version") or self.options.get("version")
        fixed_override_raw = self.options.get("fixed_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied incus_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(INCUS_ALL_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Incus daemon version "
                    "(provide --version from `incus version` or package inventory)."
                ),
                "remediation": (
                    "Upgrade Incus to 7.7.0+ (or apply patched 6.0.8+ LTS maintenance updates) "
                    "and restrict access to the Incus API socket and TCP listener."
                ),
                "evidence": evidence,
            }

        parsed = parse_incus_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(INCUS_ALL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Incus version format: '{raw_version}'.",
                "remediation": "Upgrade Incus to 7.7.0+ (or patched 6.0.8+ LTS).",
                "evidence": evidence,
            }

        fixed_override = parse_incus_version(str(fixed_override_raw)) if fixed_override_raw else None
        vuln, matched_cves, fixed, reason = evaluate_incus_version(parsed, fixed_override=fixed_override)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.4,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Incus to {fixed} immediately, verify `oidc.audience` is configured "
                    "when using OIDC authentication, and audit project/TLS client restrictions."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(INCUS_ALL_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Incus 20-CVE Critical Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="incus_version", help="Override detected Incus version (e.g. 7.6.0 or 6.0.7)")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional patched version threshold (e.g. 6.0.8)")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.incus_version:
        opts["incus_version"] = args.incus_version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    print(IncusAuditPlugin(args.target, opts).run_audit())
