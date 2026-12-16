#!/usr/bin/env python3
"""
RTMS Audit Plugin — Oracle Fusion Middleware 11-CVE Critical CPU Compliance Audit
Target CVEs (Oracle Critical Patch Update — 11 Critical CVEs, CVSS v3.1: 9.0–9.9):
  - Oracle Forms (12.2.1.19.0, 14.1.2.0.0):
      * CVE-2026-127470 (CVSS 9.9): Forms Services, HTTP, low-priv, Scope Changed
      * CVE-2026-127468 (CVSS 9.8): Forms Services, HTTP, unauthenticated
  - Oracle Internet Directory / OID (12.2.1.4.0, 14.1.2.1.0):
      * CVE-2026-127463 (CVSS 9.8): OID LDAP Server, LDAP, unauthenticated
      * CVE-2026-127454 (CVSS 9.8): OID LDAP Server, LDAP, unauthenticated
      * CVE-2026-127451 (CVSS 9.8): OID LDAP Server, LDAP, unauthenticated
      * CVE-2026-127448 (CVSS 9.8): OID LDAP Server, LDAP, unauthenticated
      * CVE-2026-127457 (CVSS 9.1): OID Replication Server, LDAP, high-priv, Scope Changed
  - Oracle Managed File Transfer / MFT (12.2.1.4.0, 14.1.2.0.0):
      * CVE-2026-127438 (CVSS 9.8): MFT Runtime Server, SOAP, unauthenticated
  - Oracle Business Process Management / BPM Suite (12.2.1.4.0, 14.1.2.0.0):
      * CVE-2026-127434 (CVSS 9.6): Human Workflow, SOAP, low-priv, Scope Changed
      * CVE-2026-127436 (CVSS 9.0): BPM Composer, Local, Scope Changed
  - Oracle Service Delivery Platform / SDP (12.2.1.4.0, 14.1.2.0.0):
      * CVE-2026-127430 (CVSS 9.9): Messaging Enabler, T3/IIOP, low-priv, Scope Changed

Strictly read-only passive version check via supplied inventory version (`--version`,
optional `--product` and `--cpu-patched`) or public HTTP/HTTPS middleware banners.
Never authenticates, sends SOAP/LDAP/T3 payloads, or modifies middleware state.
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
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


FMW_PRODUCTS: Dict[str, Dict] = {
    "forms": {
        "label": "Oracle Forms",
        "affected_versions": {"12.2.1.19.0", "14.1.2.0.0"},
        "cves": [("CVE-2026-127470", 9.9), ("CVE-2026-127468", 9.8)],
    },
    "oid": {
        "label": "Oracle Internet Directory (OID)",
        "affected_versions": {"12.2.1.4.0", "14.1.2.1.0"},
        "cves": [
            ("CVE-2026-127463", 9.8),
            ("CVE-2026-127454", 9.8),
            ("CVE-2026-127451", 9.8),
            ("CVE-2026-127448", 9.8),
            ("CVE-2026-127457", 9.1),
        ],
    },
    "mft": {
        "label": "Oracle Managed File Transfer (MFT)",
        "affected_versions": {"12.2.1.4.0", "14.1.2.0.0"},
        "cves": [("CVE-2026-127438", 9.8)],
    },
    "bpm": {
        "label": "Oracle BPM Suite",
        "affected_versions": {"12.2.1.4.0", "14.1.2.0.0"},
        "cves": [("CVE-2026-127434", 9.6), ("CVE-2026-127436", 9.0)],
    },
    "sdp": {
        "label": "Oracle Service Delivery Platform (SDP)",
        "affected_versions": {"12.2.1.4.0", "14.1.2.0.0"},
        "cves": [("CVE-2026-127430", 9.9)],
    },
}

ORACLE_FMW_CVES: List[str] = sorted(
    cve for p in FMW_PRODUCTS.values() for cve, _ in p["cves"]
)

AFFECTED_VERSION_SET = {
    "12.2.1.4.0",
    "12.2.1.19.0",
    "14.1.2.0.0",
    "14.1.2.1.0",
}


def parse_fmw_version(text: str) -> Optional[str]:
    """
    Parse an Oracle Fusion Middleware 4- or 5-part version string into canonical 5-part form.
    Examples:
      - '12.2.1.4.0' -> '12.2.1.4.0'
      - '12.2.1.19' -> '12.2.1.19.0'
      - '14.1.2.0.0' -> '14.1.2.0.0'
      - '14.1.2.1.0' -> '14.1.2.1.0'
      - 'Oracle Forms 12.2.1.19.0' -> '12.2.1.19.0'
    """
    if not text:
        return None
    m = re.search(r"\b(12|14)\.(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?\b", text.strip())
    if not m:
        return None
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}.{m.group(4)}.{m.group(5) or '0'}"


def detect_fmw_product_hint(text: str) -> Optional[str]:
    lower = (text or "").lower()
    if "forms" in lower or "frmservlet" in lower:
        return "forms"
    if "internet directory" in lower or "oid" in lower or "ldap" in lower:
        return "oid"
    if "managed file transfer" in lower or "mft" in lower:
        return "mft"
    if "bpm" in lower or "business process" in lower or "human workflow" in lower:
        return "bpm"
    if "service delivery" in lower or "sdp" in lower or "messaging enabler" in lower:
        return "sdp"
    return None


def evaluate_fmw_version(
    canonical_version: str,
    product: Optional[str] = None,
    cpu_patched: bool = False,
) -> Tuple[bool, List[str], float, List[str], str]:
    """
    Evaluate an Oracle Fusion Middleware version (and optional product filter)
    against the 11 critical CPU CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, affected_products, reason).
    """
    if cpu_patched:
        return (
            False,
            [],
            0.0,
            [],
            f"Oracle Fusion Middleware {canonical_version} marked as patched with the latest Oracle CPU.",
        )

    selected_keys = [product] if product and product in FMW_PRODUCTS else list(FMW_PRODUCTS.keys())
    matched_cves: List[str] = []
    affected_labels: List[str] = []
    max_cvss = 0.0

    for key in selected_keys:
        meta = FMW_PRODUCTS[key]
        if canonical_version in meta["affected_versions"]:
            affected_labels.append(meta["label"])
            for cve, score in meta["cves"]:
                if cve not in matched_cves:
                    matched_cves.append(cve)
                max_cvss = max(max_cvss, score)

    if matched_cves:
        return (
            True,
            matched_cves,
            max_cvss,
            affected_labels,
            (
                f"Oracle Fusion Middleware {canonical_version} ({', '.join(affected_labels)}) "
                f"matches {len(matched_cves)} critical Oracle CPU CVE(s): {', '.join(matched_cves)} "
                f"(CVSS v3.1 up to {max_cvss})."
            ),
        )

    return (
        False,
        [],
        0.0,
        [],
        f"Oracle Fusion Middleware {canonical_version} is outside the listed affected versions ({', '.join(sorted(AFFECTED_VERSION_SET))}).",
    )


class OracleFusionMiddlewareAuditPlugin(BasePlugin):
    name = "oracle_fusion_middleware_cve_2026_127468_audit"
    description = (
        "Passive version compliance check for Oracle Fusion Middleware 11-CVE critical CPU bundle "
        "across Oracle Forms, OID, MFT, BPM Suite, and SDP "
        "(CVE-2026-127430 through CVE-2026-127470, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "oracle_fusion_middleware_cve_2026_127468_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(ORACLE_FMW_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 7001))
        scheme = "https" if port in (443, 7002, 8443, 9002) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], Optional[str], List[str]]:
        """Passively inspect public Fusion Middleware HTTP banners."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        probe_paths = [
            "/forms/frmservlet",
            "/mftconsole/",
            "/bpm/composer",
            "/console/login/LoginForm.jsp",
            "/",
        ]
        for path in probe_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,*/*"},
                method="GET",
            )
            body = ""
            headers_blob = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(32768).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in e.headers.items()) if e.headers else ""
                    body = e.read(16384).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            combined = f"{headers_blob}\n{body}"
            if any(k in combined.lower() for k in ("oracle", "weblogic", "frmservlet", "mftconsole", "fusion")):
                ver = parse_fmw_version(combined)
                hint = detect_fmw_product_hint(f"{path} {combined}")
                if ver:
                    evidence.append(f"Passively extracted Oracle Fusion Middleware version from {url}: {ver}")
                    return ver, hint, evidence
                evidence.append(f"Oracle Fusion Middleware fingerprint observed at {url}, but exact version not exposed.")
        return None, None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("fmw_version") or self.options.get("version")
        product = str(self.options.get("product") or "").strip().lower() or None
        cpu_patched = bool(self.options.get("cpu_patched", False))
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied fmw_version option: {raw_version}")
            if not product:
                product = detect_fmw_product_hint(str(raw_version))
        elif self.target:
            raw_version, probed_hint, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)
            if not product:
                product = probed_hint

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ORACLE_FMW_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Oracle Fusion Middleware version "
                    "(provide --version such as '12.2.1.4.0', '12.2.1.19.0', '14.1.2.0.0', or '14.1.2.1.0' "
                    "and optional --product forms|oid|mft|bpm|sdp)."
                ),
                "remediation": (
                    "Apply the latest Oracle Fusion Middleware Critical Patch Update (CPU) Bundle Patch "
                    "for Forms, OID, MFT, BPM Suite, and SDP."
                ),
                "evidence": evidence,
            }

        canonical = parse_fmw_version(str(raw_version))
        if not canonical:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ORACLE_FMW_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Oracle Fusion Middleware version format: '{raw_version}'.",
                "remediation": "Apply the latest Oracle Fusion Middleware Critical Patch Update (CPU).",
                "evidence": evidence,
            }

        vuln, matched_cves, max_cvss, affected_labels, reason = evaluate_fmw_version(
            canonical, product=product, cpu_patched=cpu_patched
        )

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": canonical,
                "fixed_version": "Oracle Fusion Middleware CPU Bundle Patch (Dec 2026+)",
                "finding": reason,
                "remediation": (
                    "Apply the Oracle Critical Patch Update (CPU) security patch for the affected "
                    f"Oracle Fusion Middleware component(s) ({', '.join(affected_labels)}) and restrict "
                    "untrusted network exposure on HTTP, LDAP, SOAP, and T3/IIOP listeners."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ORACLE_FMW_CVES),
            "severity": "NONE",
            "detected_version": canonical,
            "fixed_version": "Oracle Fusion Middleware CPU Bundle Patch (Dec 2026+)",
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Oracle Fusion Middleware 11-CVE CPU Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="fmw_version", help="Fusion Middleware version (e.g. 12.2.1.4.0, 12.2.1.19.0, 14.1.2.0.0, 14.1.2.1.0)")
    parser.add_argument("--product", choices=sorted(FMW_PRODUCTS.keys()), help="Optional Fusion Middleware component (forms, oid, mft, bpm, sdp)")
    parser.add_argument("--cpu-patched", action="store_true", help="Mark target as patched with the Oracle CPU Bundle Patch")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.fmw_version:
        opts["fmw_version"] = args.fmw_version
    if args.product:
        opts["product"] = args.product
    if args.cpu_patched:
        opts["cpu_patched"] = True
    print(OracleFusionMiddlewareAuditPlugin(args.target, opts).run_audit())
