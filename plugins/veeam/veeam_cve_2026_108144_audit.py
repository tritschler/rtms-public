#!/usr/bin/env python3
"""
RTMS Audit Plugin — Veeam Backup & Replication and Veeam ONE 8-CVE Compliance Audit
Target CVEs (CVSS v4.0: 9.3–9.5):
  Veeam Backup & Replication:
  - CVE-2026-108144 (CVSS 9.5): Unauthenticated privilege escalation during pending
    Enterprise Manager registration (13.0 to < 13.1.2).
  - CVE-2026-87904  (CVSS 9.4): Missing authorization check in SSH file transfer interface
    (12 to < 12.3.2.4934, 13.0 to < 13.1.2).
  - CVE-2026-108145 (CVSS 9.4): Backup Operator job management privilege escalation
    (13.0 to < 13.1.2).
  - CVE-2026-93025  (CVSS 9.4): Missing server-side authorization in credential management
    (12 to < 12.3.2.4934, 13.0 to < 13.1.2).
  - CVE-2026-93027  (CVSS 9.4): Missing authorization checks on SSH connector interfaces
    (12 to < 12.3.2.4934, 13.0 to < 13.1.2).
  - CVE-2026-105479 (CVSS 9.3): Veeam Updater Linux/Appliance bundle processing prior to
    signature verification (13.0 to < 13.1.2).

  Veeam ONE:
  - CVE-2026-107668 (CVSS 9.3): Local arbitrary file write via Veeam ONE Analytics Service
    (13.0 to < 13.1.0.7940).
  - CVE-2026-107670 (CVSS 9.3): Local privilege escalation via Veeam ONE Data Collection Service
    (13.0 to < 13.1.0.7940).

Strictly read-only passive version compliance check via public REST/web metadata
or supplied Veeam product and version string.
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


VEEAM_VBR_12_CVES: List[str] = [
    "CVE-2026-87904",
    "CVE-2026-93025",
    "CVE-2026-93027",
]

VEEAM_VBR_13_CVES: List[str] = [
    "CVE-2026-108144",
    "CVE-2026-87904",
    "CVE-2026-108145",
    "CVE-2026-93025",
    "CVE-2026-93027",
    "CVE-2026-105479",
]

VEEAM_ONE_13_CVES: List[str] = [
    "CVE-2026-107668",
    "CVE-2026-107670",
]

ALL_VEEAM_CVES: List[str] = VEEAM_VBR_13_CVES + VEEAM_ONE_13_CVES


def detect_veeam_product(text: str = "", explicit: str = "") -> str:
    """Return normalized Veeam product identifier: 'one' or 'vbr'."""
    norm = (explicit or "").strip().lower()
    if norm in ("one", "veeam_one", "veeam-one", "veeam one"):
        return "one"
    if norm in ("vbr", "backup", "backup_and_replication", "veeam_vbr"):
        return "vbr"
    if "veeam one" in (text or "").lower() or "veeam_one" in (text or "").lower():
        return "one"
    return "vbr"


def parse_veeam_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse a Veeam Backup & Replication or Veeam ONE version into (major, minor, patch, build).
    Examples:
      - '13.0.1.1071' -> (13, 0, 1, 1071)
      - '13.1.2' -> (13, 1, 2, 0)
      - '12.3.2.4165' -> (12, 3, 2, 4165)
      - 'Veeam ONE 13.0.0.5000' -> (13, 0, 0, 5000)
    """
    if not text:
        return None

    patterns = [
        r"(?:Veeam(?:\s+Backup\s*&\s*Replication|\s+ONE)?|buildVersion|serverVersion)[\s\"':=/-]+v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3) or 0),
                int(m.group(4) or 0),
            )
    return None


def format_veeam_version(version: Tuple[int, int, int, int]) -> str:
    major, minor, patch, build = version
    return f"{major}.{minor}.{patch}.{build}" if build else f"{major}.{minor}.{patch}"


def is_veeam_version_vulnerable(
    version: Tuple[int, int, int, int],
    product: str = "vbr",
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate Veeam Backup & Replication or Veeam ONE version against the 8 critical CVEs:
      - VBR 12.x: 12.0.0.0 <= v < 12.3.2.4934 -> 3 CVEs (CVSS 9.4), fixed in 12.3.2.4934
      - VBR 13.x: 13.0.0.0 <= v < 13.1.2.0    -> 6 CVEs (CVSS 9.5), fixed in 13.1.2
      - ONE 13.x: 13.0.0.0 <= v < 13.1.0.7940 -> 2 CVEs (CVSS 9.3), fixed in 13.1.0.7940
    Returns (is_vulnerable, fixed_version, matching_cves, max_cvss).
    """
    prod = detect_veeam_product("", product)

    if prod == "one":
        if (13, 0, 0, 0) <= version < (13, 1, 0, 7940):
            return True, "13.1.0.7940", list(VEEAM_ONE_13_CVES), 9.3
        return False, "13.1.0.7940", [], 0.0

    # Veeam Backup & Replication
    if (12, 0, 0, 0) <= version < (12, 3, 2, 4934):
        return True, "12.3.2.4934", list(VEEAM_VBR_12_CVES), 9.4

    if (13, 0, 0, 0) <= version < (13, 1, 2, 0):
        return True, "13.1.2", list(VEEAM_VBR_13_CVES), 9.5

    fixed = "12.3.2.4934" if version[0] == 12 else "13.1.2"
    return False, fixed, [], 0.0


class VeeamAuditPlugin(BasePlugin):
    name = "veeam_cve_2026_108144_audit"
    description = (
        "Passive version compliance check for Veeam Backup & Replication and Veeam ONE "
        "authorization & privilege escalation advisories (8 CVEs, CVSS 9.5)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "veeam_cve_2026_108144_audit",
            "description": (
                "Passive version compliance check for Veeam Backup & Replication and Veeam ONE "
                "authorization & privilege escalation advisories (8 CVEs, CVSS 9.5)"
            ),
            "severity": "CRITICAL",
            "cve": (
                "CVE-2026-108144, CVE-2026-87904, CVE-2026-108145, CVE-2026-93025, "
                "CVE-2026-93027, CVE-2026-105479, CVE-2026-107668, CVE-2026-107670"
            ),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 9419))
        scheme = "https" if port in (443, 8443, 9419, 9443, 1239) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/api/v1/serverInfo", "/api/v2/about", "/api/", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/html, */*",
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

            detected_prod = detect_veeam_product(f"{headers_blob}\n{body}")
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    raw_ver = data.get("buildVersion") or data.get("serverVersion") or data.get("version")
                    if raw_ver:
                        parsed = parse_veeam_version(str(raw_ver))
                        if parsed:
                            ver_str = format_veeam_version(parsed)
                            evidence.append(f"Veeam version extracted from JSON at {path}: {ver_str}")
                            return ver_str, detected_prod, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            if "veeam" in combined.lower():
                parsed = parse_veeam_version(combined)
                if parsed:
                    ver_str = format_veeam_version(parsed)
                    evidence.append(f"Veeam version extracted passively from {path}: {ver_str}")
                    return ver_str, detected_prod, evidence
                evidence.append(f"Veeam indicators observed on {path} (exact build version not disclosed)")

        return None, None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("veeam_version") or self.options.get("version")
        explicit_product = str(self.options.get("product", "")).strip()
        evidence: List[str] = []
        probed_product: Optional[str] = None

        if raw_version:
            evidence.append(f"Using supplied veeam_version option: {raw_version}")
        else:
            raw_version, probed_product, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        product = detect_veeam_product(str(raw_version or ""), explicit_product or (probed_product or ""))
        product_label = "Veeam ONE" if product == "one" else "Veeam Backup & Replication"
        relevant_cves = list(VEEAM_ONE_13_CVES) if product == "one" else list(VEEAM_VBR_13_CVES)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_VEEAM_CVES),
                "severity": "INFO",
                "finding": f"Could not passively determine {product_label} build version.",
                "remediation": (
                    "Verify installed Veeam build version in the management console and upgrade "
                    "VBR to 12.3.2.4934+ / 13.1.2+ or Veeam ONE to 13.1.0.7940+."
                ),
                "evidence": evidence,
            }

        parsed = parse_veeam_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": relevant_cves,
                "severity": "INFO",
                "finding": f"Unrecognized {product_label} version format: '{raw_version}'.",
                "remediation": (
                    "Upgrade Veeam Backup & Replication to 12.3.2.4934+ / 13.1.2+ or "
                    "Veeam ONE to 13.1.0.7940+."
                ),
                "evidence": evidence,
            }

        vuln, fixed, matched_cves, max_cvss = is_veeam_version_vulnerable(parsed, product=product)
        ver_display = format_veeam_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{product_label} {ver_display} is affected by {len(matched_cves)} critical "
                    f"CVE(s): {', '.join(matched_cves)} (patched in {fixed})."
                ),
                "remediation": f"Upgrade {product_label} to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": relevant_cves,
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"{product_label} {ver_display} is compliant (patched baseline: {fixed}).",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Veeam Backup & Replication / Veeam ONE 8-CVE Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="veeam_version", help="Override detected Veeam version string")
    parser.add_argument(
        "--product",
        choices=["vbr", "one", "auto"],
        default="auto",
        help="Veeam product ('vbr' for Backup & Replication, 'one' for Veeam ONE)",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.veeam_version:
        opts["veeam_version"] = args.veeam_version
    if args.product != "auto":
        opts["product"] = args.product
    print(VeeamAuditPlugin(args.target, opts).run_audit())
