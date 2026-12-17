#!/usr/bin/env python3
"""
RTMS Audit Plugin — Cisco Secure Firewall ASA & FTD VPN Web Server Compliance Audit
Target CVE:
  - CVE-2026-131524 (CVSS v3.1: 10.0, Critical): Buffer handling vulnerability in the
    VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software
    and Cisco Secure Firewall Threat Defense (FTD) Software.

Affected Branches (per NVD CPE records / Cisco Advisory cisco-sa-asaftd-vpn-rce-r4rHZ4QV):
  - Cisco Secure Firewall ASA Software:
      * 9.16.x: 9.16.1 through 9.16.4.92
      * 9.18.x: 9.18.1 through 9.18.4.135
      * 9.19.x: 9.19.1 through 9.19.1.42
      * 9.20.x: 9.20.1 through 9.20.4.235
      * 9.22.x: 9.22.1.1 through 9.22.3.5
      * 9.23.x: 9.23.1 through 9.23.1.195
      * 9.24.x: 9.24.1 through 9.24.1.155
  - Cisco Secure Firewall Threat Defense (FTD) Software:
      * 7.0.x: 7.0.0 through 7.0.9
      * 7.2.x: 7.2.0 through 7.2.11
      * 7.3.x: 7.3.0 through 7.3.1.2
      * 7.4.x: 7.4.0 through 7.4.7
      * 7.6.x: 7.6.0 through 7.6.4
      * 7.7.x: 7.7.0 through 7.7.11
      * 10.0.x: 10.0.0

Strictly read-only passive version compliance check via supplied inventory version
(`--version`) or non-intrusive GET requests to standard public Cisco WebVPN portal
resources (`/+CSCOE+/logon.html`, `/+CSCOE+/win.js`, `/`).
Does NOT send crafted buffers, authenticate, or modify target firewall state.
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


CISCO_ASA_FTD_CVES: List[str] = ["CVE-2026-131524"]

# (branch_major, branch_minor) -> (min_vuln_tuple, max_vuln_tuple, upgrade_guidance)
ASA_AFFECTED_BRANCHES: Dict[
    Tuple[int, int], Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int], str]
] = {
    (9, 16): ((9, 16, 1, 0), (9, 16, 4, 92), "Migrate to a supported fixed ASA release (e.g. 9.18.4.136+ / 9.20.4.236+ / 9.22.3.6+ / 9.24.1.156+)"),
    (9, 18): ((9, 18, 1, 0), (9, 18, 4, 135), "9.18.4.136+ (or newer fixed ASA branch)"),
    (9, 19): ((9, 19, 1, 0), (9, 19, 1, 42), "Migrate to a supported fixed ASA release (e.g. 9.20.4.236+ / 9.22.3.6+ / 9.24.1.156+)"),
    (9, 20): ((9, 20, 1, 0), (9, 20, 4, 235), "9.20.4.236+ (or newer fixed ASA branch)"),
    (9, 22): ((9, 22, 1, 1), (9, 22, 3, 5), "9.22.3.6+ (or newer fixed ASA branch)"),
    (9, 23): ((9, 23, 1, 0), (9, 23, 1, 195), "9.23.1.196+ (or migrate to 9.24.1.156+)"),
    (9, 24): ((9, 24, 1, 0), (9, 24, 1, 155), "9.24.1.156+"),
}

FTD_AFFECTED_BRANCHES: Dict[
    Tuple[int, int], Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int], str]
] = {
    (7, 0): ((7, 0, 0, 0), (7, 0, 9, 0), "7.0.10+ (or migrate to a supported fixed FTD release)"),
    (7, 2): ((7, 2, 0, 0), (7, 2, 11, 0), "7.2.12+ (or newer fixed FTD branch)"),
    (7, 3): ((7, 3, 0, 0), (7, 3, 1, 2), "Migrate to a supported fixed FTD release (7.4.8+ / 7.6.5+ / 7.7.12+)"),
    (7, 4): ((7, 4, 0, 0), (7, 4, 7, 0), "7.4.8+"),
    (7, 6): ((7, 6, 0, 0), (7, 6, 4, 0), "7.6.5+"),
    (7, 7): ((7, 7, 0, 0), (7, 7, 11, 0), "7.7.12+"),
    (10, 0): ((10, 0, 0, 0), (10, 0, 0, 0), "10.0.1+ (or Cisco fixed 10.0.x release)"),
}


def parse_cisco_asa_ftd_version(text: str) -> Optional[Tuple[int, int, int, int, str]]:
    """
    Parse a Cisco Secure Firewall ASA or FTD version string into
    (major, minor, maint, interim, product) where product is 'asa' or 'ftd'.

    Supports both dotted notation ('9.20.4.34', '7.4.7', '10.0.0') and Cisco
    parenthesized ASA notation ('9.20(4)34', '9.18(4)135', 'ASA 9.22(3)5').
    """
    if not text:
        return None

    clean = text.strip()
    lower = clean.lower()

    product_hint = ""
    if any(tok in lower for tok in ("ftd", "threat defense", "firepower threat")):
        product_hint = "ftd"
    elif any(tok in lower for tok in ("asa", "adaptive security")):
        product_hint = "asa"

    # Pattern 1: Cisco parenthesized ASA syntax, e.g., 9.20(4)34 or 9.24(1)
    m_paren = re.search(
        r"\b(9)\.(\d{1,2})\((\d{1,3})\)(?:\.?(\d{1,4}))?\b",
        clean,
        re.IGNORECASE,
    )
    if m_paren:
        return (
            int(m_paren.group(1)),
            int(m_paren.group(2)),
            int(m_paren.group(3)),
            int(m_paren.group(4) or 0),
            "asa",
        )

    # Pattern 2: Labeled ASA/FTD dotted version in banner/header/text
    m_labeled = re.search(
        r"(?:Cisco\s+(?:Secure\s+Firewall\s+)?(?:ASA|Adaptive\s+Security\s+Appliance|FTD|Threat\s+Defense)|ASA|FTD)[^0-9\r\n]{1,35}v?(7|9|10)\.(\d{1,2})\.(\d{1,3})(?:\.(\d{1,4}))?",
        clean,
        re.IGNORECASE,
    )
    if m_labeled:
        v1 = int(m_labeled.group(1))
        v2 = int(m_labeled.group(2))
        v3 = int(m_labeled.group(3))
        v4 = int(m_labeled.group(4) or 0)
        prod = product_hint or ("asa" if v1 == 9 else "ftd")
        return (v1, v2, v3, v4, prod)

    # Pattern 3: Standalone dotted version string (e.g., --version 9.20.4.34 or 7.4.7 or 10.0.0)
    m_raw = re.match(
        r"^\s*v?(7|9|10)\.(\d{1,2})\.(\d{1,3})(?:\.(\d{1,4}))?(?:[-._][0-9a-zA-Z]+)?\s*$",
        clean,
        re.IGNORECASE,
    )
    if m_raw:
        v1 = int(m_raw.group(1))
        v2 = int(m_raw.group(2))
        v3 = int(m_raw.group(3))
        v4 = int(m_raw.group(4) or 0)
        prod = product_hint or ("asa" if v1 == 9 else "ftd")
        return (v1, v2, v3, v4, prod)

    return None


def format_cisco_version(v1: int, v2: int, v3: int, v4: int) -> str:
    if v4 > 0:
        return f"{v1}.{v2}.{v3}.{v4}"
    return f"{v1}.{v2}.{v3}"


def evaluate_cisco_asa_ftd_version(
    v1: int,
    v2: int,
    v3: int,
    v4: int = 0,
    product: str = "asa",
) -> Tuple[bool, str, str]:
    """
    Evaluate whether a Cisco ASA or FTD version is affected by CVE-2026-131524 (CVSS 10.0).
    Returns (is_vulnerable, fixed_guidance, reason).
    """
    ver = (v1, v2, v3, v4)
    disp = format_cisco_version(v1, v2, v3, v4)
    prod_norm = product.lower()
    if prod_norm not in ("asa", "ftd"):
        prod_norm = "asa" if v1 == 9 else "ftd"

    if prod_norm == "asa":
        bounds = ASA_AFFECTED_BRANCHES.get((v1, v2))
        if bounds:
            min_v, max_v, guidance = bounds
            if min_v <= ver <= max_v:
                return (
                    True,
                    guidance,
                    (
                        f"Cisco Secure Firewall ASA {disp} is within the affected {v1}.{v2}.x range "
                        f"({format_cisco_version(*min_v)}–{format_cisco_version(*max_v)}) for CVE-2026-131524 (CVSS 10.0)."
                    ),
                )
            if ver > max_v:
                return (
                    False,
                    guidance,
                    f"Cisco Secure Firewall ASA {disp} is newer than the highest affected {v1}.{v2}.x release ({format_cisco_version(*max_v)}).",
                )
        return (
            False,
            "Verify against Cisco advisory cisco-sa-asaftd-vpn-rce-r4rHZ4QV",
            f"Cisco Secure Firewall ASA {disp} is outside the documented CVE-2026-131524 affected branches.",
        )

    bounds = FTD_AFFECTED_BRANCHES.get((v1, v2))
    if bounds:
        min_v, max_v, guidance = bounds
        if min_v <= ver <= max_v:
            return (
                True,
                guidance,
                (
                    f"Cisco Secure Firewall Threat Defense (FTD) {disp} is within the affected {v1}.{v2}.x range "
                    f"({format_cisco_version(*min_v)}–{format_cisco_version(*max_v)}) for CVE-2026-131524 (CVSS 10.0)."
                ),
            )
        if ver > max_v:
            return (
                False,
                guidance,
                f"Cisco Secure Firewall Threat Defense (FTD) {disp} is newer than the highest affected {v1}.{v2}.x release ({format_cisco_version(*max_v)}).",
            )
    return (
        False,
        "Verify against Cisco advisory cisco-sa-asaftd-vpn-rce-r4rHZ4QV",
        f"Cisco Secure Firewall Threat Defense (FTD) {disp} is outside the documented CVE-2026-131524 affected branches.",
    )


class CiscoASAFTDAuditPlugin(BasePlugin):
    name = "cisco_asa_ftd_cve_2026_131524_audit"
    description = (
        "Passive version compliance check for Cisco Secure Firewall ASA & FTD VPN web server "
        "critical vulnerability (CVE-2026-131524, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": self.name,
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-131524",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        if target_services is None:
            return True
        if isinstance(target_services, (list, set, tuple)):
            ports = set()
            for p in target_services:
                try:
                    ports.add(int(p))
                except (ValueError, TypeError):
                    continue
            return bool(ports & {443, 8443, 4443, 80, 8080}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (443, 8443, 4443, 80, 8080):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("http", "https", "ssl", "cisco", "asa", "ftd", "vpn")):
                    return True
            return False
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443, 4443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_vpn_portal(self, base_url: str, timeout: int) -> Tuple[Optional[str], bool, List[str]]:
        evidence: List[str] = []
        vpn_detected = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        candidate_paths = (
            "/+CSCOE+/logon.html",
            "/+CSCOE+/win.js",
            "/",
        )
        cisco_markers = (
            "/+cscoe+/",
            "webvpn",
            "cisco adaptive security appliance",
            "cisco secure firewall",
            "anyconnect",
            "ssl vpn service",
            "csco_webvpn",
        )

        for path in candidate_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_str = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(32768).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                headers_str = "\n".join(f"{k}: {v}" for k, v in e.headers.items()) if e.headers else ""
                try:
                    body = e.read(16384).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive probe {url} failed: {e}")
                continue

            combined = f"{headers_str}\n{body}"
            combined_lower = combined.lower()
            if any(marker in combined_lower for marker in cisco_markers):
                vpn_detected = True
                evidence.append(f"Cisco ASA/FTD VPN web server fingerprint detected at {path}")

            parsed = parse_cisco_asa_ftd_version(combined)
            if parsed:
                ver_str = format_cisco_version(*parsed[:4])
                evidence.append(f"Version extracted passively from {path}: {parsed[4].upper()} {ver_str}")
                return f"{parsed[4].upper()} {ver_str}", True, evidence

        return None, vpn_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = (
            self.options.get("cisco_version")
            or self.options.get("asa_version")
            or self.options.get("ftd_version")
            or self.options.get("version")
        )
        evidence: List[str] = []
        vpn_detected = False

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
        else:
            raw_version, vpn_detected, probe_ev = self._probe_vpn_portal(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            finding = (
                "Cisco ASA/FTD VPN web server detected, but exact software version is not passively exposed. "
                "Manual inventory verification (`show version`) is required for CVE-2026-131524."
                if vpn_detected
                else "Could not passively detect Cisco ASA/FTD software version."
            )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(CISCO_ASA_FTD_CVES),
                "severity": "HIGH" if vpn_detected else "INFO",
                "vpn_portal_detected": vpn_detected,
                "finding": finding,
                "remediation": (
                    "Run `show version` on the appliance and apply the fixed ASA/FTD release "
                    "published in Cisco Advisory cisco-sa-asaftd-vpn-rce-r4rHZ4QV."
                ),
                "evidence": evidence,
            }

        parsed = parse_cisco_asa_ftd_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(CISCO_ASA_FTD_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Cisco ASA/FTD version format: '{raw_version}'.",
                "remediation": (
                    "Provide an ASA (e.g., 9.20.4.34 or 9.20(4)34) or FTD (e.g., 7.4.7 or 10.0.0) "
                    "version string and verify against cisco-sa-asaftd-vpn-rce-r4rHZ4QV."
                ),
                "evidence": evidence,
            }

        v1, v2, v3, v4, prod = parsed
        vuln, fixed, reason = evaluate_cisco_asa_ftd_version(v1, v2, v3, v4, prod)
        ver_display = format_cisco_version(v1, v2, v3, v4)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(CISCO_ASA_FTD_CVES),
                "severity": "CRITICAL",
                "cvss": 10.0,
                "product": prod.upper(),
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Cisco Secure Firewall {prod.upper()} immediately to {fixed} "
                    "per Cisco Advisory cisco-sa-asaftd-vpn-rce-r4rHZ4QV, and restrict exposed "
                    "VPN web server interfaces where not required."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(CISCO_ASA_FTD_CVES),
            "severity": "NONE",
            "product": prod.upper(),
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Cisco Secure Firewall ASA & FTD CVE-2026-131524 Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target firewall hostname, IP, or HTTPS URL")
    parser.add_argument(
        "--version",
        dest="cisco_version",
        help="Override detected version string (e.g. 'ASA 9.20(4)34', '9.24.1.155', 'FTD 7.4.7', '10.0.0')",
    )
    parser.add_argument("--port", type=int, default=443, help="HTTPS/HTTP port (default: 443)")
    args = parser.parse_args()
    opts: Dict[str, object] = {"port": args.port}
    if args.cisco_version:
        opts["cisco_version"] = args.cisco_version
    print(CiscoASAFTDAuditPlugin(args.target, opts).run_audit())
