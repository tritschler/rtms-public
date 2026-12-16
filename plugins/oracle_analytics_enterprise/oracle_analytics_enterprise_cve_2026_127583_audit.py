#!/usr/bin/env python3
"""
RTMS Audit Plugin — Oracle Analytics, Hyperion & Hospitality OPERA 5 CPU Audit
Target CVEs (Oracle Critical Patch Update — 3 Critical CVEs, CVSS v3.1: 9.0–9.9):
  - CVE-2026-127583 (CVSS v3.1: 9.9, Critical): Oracle Hyperion Calculation Manager
    (component: Rules), HTTP, low-privileged, Scope Changed.
      * Affected: 11.2.26
  - CVE-2026-127566 (CVSS v3.1: 9.1, Critical): Oracle Business Intelligence Enterprise
    Edition / Oracle Analytics (component: BI Platform Security), TLS, unauthenticated.
      * Affected: 8.2.0.0.0, 12.2.1.4.0, 26.01.0.0.0
  - CVE-2026-127581 (CVSS v3.1: 9.0, Critical): Oracle Hospitality OPERA 5 Property
    Services (component: Opera Servlet), HTTP, low-privileged, UI:R, Scope Changed.
      * Affected: 5.6.27.0–5.6.27.9, 5.6.28.0–5.6.28.3

Strictly read-only passive version check via supplied inventory version (`--version`,
optional `--product` and `--cpu-patched`) or public HTTP/HTTPS login page banners.
Never authenticates or submits form/servlet inputs.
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


ORACLE_ANALYTICS_CVES: List[str] = [
    "CVE-2026-127583",
    "CVE-2026-127566",
    "CVE-2026-127581",
]

OBIEE_AFFECTED = {(8, 2, 0, 0, 0), (12, 2, 1, 4, 0), (26, 1, 0, 0, 0)}


def parse_oracle_app_version(text: str) -> Optional[Tuple[Tuple[int, ...], str, Optional[str]]]:
    """
    Parse version strings for Hyperion Calculation Manager, OBIEE, or Hospitality OPERA 5.
    Returns (version_tuple, display_str, product_hint_or_None).
    """
    if not text:
        return None
    clean = text.strip()
    lower = clean.lower()

    hint: Optional[str] = None
    if "hyperion" in lower or "calcmgr" in lower or "calculation manager" in lower:
        hint = "hyperion"
    elif "opera" in lower or "hospitality" in lower:
        hint = "opera5"
    elif "bi " in lower or "obiee" in lower or "analytics" in lower or "business intelligence" in lower:
        hint = "obiee"

    m = re.search(r"\b(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?(?:\.(\d{1,2}))?(?:\.(\d{1,2}))?\b", clean)
    if not m:
        return None
    parts = [int(g) for g in m.groups() if g is not None]
    disp = ".".join(g for g in m.groups() if g is not None)

    if hint is None:
        if len(parts) >= 3 and parts[0] == 11 and parts[1] == 2:
            hint = "hyperion"
        elif len(parts) >= 3 and parts[0] == 5 and parts[1] == 6:
            hint = "opera5"
        elif parts[0] in (8, 12, 26):
            hint = "obiee"

    return (tuple(parts), disp, hint)


def evaluate_oracle_app_version(
    version: Tuple[int, ...],
    display: str,
    product: Optional[str] = None,
    cpu_patched: bool = False,
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate version against CVE-2026-127583 (Hyperion), CVE-2026-127566 (OBIEE),
    and CVE-2026-127581 (Hospitality OPERA 5).
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    if cpu_patched:
        return (
            False,
            [],
            0.0,
            "Oracle CPU Security Patch",
            f"Oracle Enterprise App {display} marked as patched with the Oracle CPU.",
        )

    padded5 = version + (0,) * max(0, 5 - len(version))
    padded4 = version + (0,) * max(0, 4 - len(version))
    padded3 = version + (0,) * max(0, 3 - len(version))

    if product in (None, "hyperion") and padded3[:3] == (11, 2, 26):
        return (
            True,
            ["CVE-2026-127583"],
            9.9,
            "Oracle Hyperion 11.2.26 CPU Patch / 11.2.27+",
            f"Oracle Hyperion Calculation Manager {display} is affected by CVE-2026-127583 (CVSS v3.1: 9.9).",
        )

    if product in (None, "obiee") and padded5[:5] in OBIEE_AFFECTED:
        return (
            True,
            ["CVE-2026-127566"],
            9.1,
            "Oracle BI Enterprise Edition CPU Patch",
            f"Oracle Business Intelligence Enterprise Edition {display} is affected by CVE-2026-127566 (CVSS v3.1: 9.1).",
        )

    if product in (None, "opera5"):
        v4 = padded4[:4]
        if (5, 6, 27, 0) <= v4 <= (5, 6, 27, 9):
            return (
                True,
                ["CVE-2026-127581"],
                9.0,
                "5.6.27.10+ (Oracle Hospitality OPERA 5 CPU Patch)",
                f"Oracle Hospitality OPERA 5 Property Services {display} (5.6.27.0–5.6.27.9) is affected by CVE-2026-127581 (CVSS v3.1: 9.0).",
            )
        if (5, 6, 28, 0) <= v4 <= (5, 6, 28, 3):
            return (
                True,
                ["CVE-2026-127581"],
                9.0,
                "5.6.28.4+ (Oracle Hospitality OPERA 5 CPU Patch)",
                f"Oracle Hospitality OPERA 5 Property Services {display} (5.6.28.0–5.6.28.3) is affected by CVE-2026-127581 (CVSS v3.1: 9.0).",
            )

    return (
        False,
        [],
        0.0,
        "Oracle CPU Security Patch",
        f"Oracle Enterprise Application version {display} is outside the affected ranges for CVE-2026-127583, CVE-2026-127566, and CVE-2026-127581.",
    )


class OracleAnalyticsEnterpriseAuditPlugin(BasePlugin):
    name = "oracle_analytics_enterprise_cve_2026_127583_audit"
    description = (
        "Passive version compliance check for Oracle Hyperion Calculation Manager, "
        "Oracle BI Enterprise Edition (OBIEE), and Oracle Hospitality OPERA 5 CPU advisories "
        "(CVE-2026-127583 / CVE-2026-127566 / CVE-2026-127581, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "oracle_analytics_enterprise_cve_2026_127583_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(ORACLE_ANALYTICS_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443, 9503) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/analytics/", "/calcmgr/", "/OperaLogin/", "/"):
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
            if any(k in combined.lower() for k in ("oracle", "hyperion", "opera", "business intelligence", "obiee")):
                parsed = parse_oracle_app_version(combined)
                if parsed:
                    evidence.append(f"Passively extracted Oracle application version from {url}: {parsed[1]}")
                    return parsed[1], parsed[2], evidence
                evidence.append(f"Oracle application fingerprint observed at {url}, but exact version not exposed.")
        return None, None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("oracle_version") or self.options.get("version")
        product = str(self.options.get("product") or "").strip().lower() or None
        cpu_patched = bool(self.options.get("cpu_patched", False))
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied oracle_version option: {raw_version}")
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
                "cve": list(ORACLE_ANALYTICS_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Oracle Hyperion / OBIEE / OPERA 5 version "
                    "(provide --version and optional --product hyperion|obiee|opera5)."
                ),
                "remediation": "Apply the latest Oracle Critical Patch Update (CPU) for the deployed application.",
                "evidence": evidence,
            }

        parsed = parse_oracle_app_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ORACLE_ANALYTICS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Oracle application version format: '{raw_version}'.",
                "remediation": "Apply the latest Oracle Critical Patch Update (CPU).",
                "evidence": evidence,
            }

        ver_tuple, disp, hint = parsed
        effective_product = product or hint
        vuln, matched_cves, max_cvss, fixed, reason = evaluate_oracle_app_version(
            ver_tuple, disp, product=effective_product, cpu_patched=cpu_patched
        )

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": disp,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Apply the Oracle Critical Patch Update ({fixed}) and restrict network exposure.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ORACLE_ANALYTICS_CVES),
            "severity": "NONE",
            "detected_version": disp,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Oracle Hyperion, OBIEE & Hospitality OPERA 5 CPU Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="oracle_version", help="Application version (e.g. 11.2.26, 12.2.1.4.0, 5.6.28.3)")
    parser.add_argument("--product", choices=["hyperion", "obiee", "opera5"], help="Optional product selector")
    parser.add_argument("--cpu-patched", action="store_true", help="Mark target as patched with the Oracle CPU")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.oracle_version:
        opts["oracle_version"] = args.oracle_version
    if args.product:
        opts["product"] = args.product
    if args.cpu_patched:
        opts["cpu_patched"] = True
    print(OracleAnalyticsEnterpriseAuditPlugin(args.target, opts).run_audit())
