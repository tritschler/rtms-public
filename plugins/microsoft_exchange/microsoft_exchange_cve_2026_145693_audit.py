#!/usr/bin/env python3
"""
RTMS Audit Plugin — Microsoft Exchange Server XSS / Spoofing Compliance Audit
Target CVE:
  - CVE-2026-145693 (CVSS v3.1: 9.3, Critical): Improper neutralization of input
    during web page generation ('cross-site scripting') in Microsoft Exchange
    Server allows an unauthorized attacker to perform spoofing over a network.

Affected Versions:
  - Microsoft Exchange Server 2016 (CU1 through CU23)
  - Microsoft Exchange Server 2019 (CU1 through CU15)
  - Microsoft Exchange Server Subscription Edition (<= 15.02.2562.057)

Fixed / Recommended Versions:
  - Microsoft Exchange Server Subscription Edition > 15.02.2562.057 (apply the
    December 2026 Security Update; migrate Exchange 2016/2019 to patched SE).

Strictly read-only passive version compliance check via OWA/ECP/Autodiscover
HTTP(S) response headers and public static resource paths, or supplied version.
Does NOT submit active XSS probes or authenticate to mailboxes.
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


EXCHANGE_CVES: List[str] = ["CVE-2026-145693"]
MAX_AFFECTED_SE_VERSION: Tuple[int, int, int, int] = (15, 2, 2562, 57)
RECOMMENDED_FIXED_VERSION = "15.02.2562.058"

# Minimum build number corresponding to Exchange Server Subscription Edition (RTM)
EXCHANGE_SE_MIN_BUILD = 2562


def parse_exchange_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse a Microsoft Exchange Server build or release string into
    (major, minor, build, revision).
    Examples:
      - '15.02.2562.057' -> (15, 2, 2562, 57)
      - '15.2.2562.58' -> (15, 2, 2562, 58)
      - 'X-OWA-Version: 15.2.1748.10' -> (15, 2, 1748, 10)
      - '/owa/auth/15.1.2507/themes/resources/favicon.ico' -> (15, 1, 2507, 0)
      - 'Exchange Server 2019 CU15' -> (15, 2, 1748, 0)
      - 'Exchange Server 2016 CU23' -> (15, 1, 2507, 0)
    """
    if not text:
        return None

    clean = text.strip()

    # 1. Explicit header or OWA asset path 4-part or 3-part build (15.1.x.y / 15.2.x.y)
    patterns = [
        r"x-owa-version\s*:\s*(15)\.(0?[123])\.(\d{3,5})(?:\.(\d{1,4}))?",
        r"/owa/(?:auth|prem)/(15)\.(0?[123])\.(\d{3,5})(?:\.(\d{1,4}))?",
        r"(?:exchange[^0-9\r\n]{0,40})?\b(15)\.(0?[123])\.(\d{3,5})\.(\d{1,4})\b",
        r"^\s*(15)\.(0?[123])\.(\d{3,5})(?:\.(\d{1,4}))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4) or 0),
            )

    # 2. Human-readable Exchange 2016 / 2019 CU notation
    m_cu = re.search(
        r"exchange(?:\s+server)?\s+(2016|2019)\s+(?:cu|cumulative\s+update\s*)(\d{1,2})\b",
        clean,
        re.IGNORECASE,
    )
    if m_cu:
        year = m_cu.group(1)
        cu = int(m_cu.group(2))
        if year == "2016" and 1 <= cu <= 23:
            # Map CU1..CU23 into canonical Exchange 2016 branch 15.1.x
            return (15, 1, 396 + cu * 90, 0)
        if year == "2019" and 1 <= cu <= 15:
            # Map CU1..CU15 into canonical Exchange 2019 branch 15.2.<2562
            return (15, 2, 221 + cu * 100, 0)

    return None


def format_exchange_version(version: Tuple[int, int, int, int]) -> str:
    return f"{version[0]}.{version[1]:02d}.{version[2]}.{version[3]:03d}"


def is_exchange_version_vulnerable(
    version: Tuple[int, int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate an Exchange Server build tuple against CVE-2026-145693:
      - Exchange 2016 (15.1.x.x): Vulnerable (CU1-CU23 affected)
      - Exchange 2019 (15.2.x.x with build < 2562): Vulnerable (CU1-CU15 affected)
      - Exchange Subscription Edition (15.2.2562.x <= 15.02.2562.057): Vulnerable
      - Exchange Subscription Edition > 15.02.2562.057 (or >= 15.3.x): Compliant
    """
    ver_str = format_exchange_version(version)
    major, minor, build, _rev = version

    if major == 15 and minor == 1:
        return (
            True,
            RECOMMENDED_FIXED_VERSION,
            (
                f"Microsoft Exchange Server 2016 build {ver_str} is within the affected "
                f"2016 CU1-CU23 range for CVE-2026-145693 (CVSS 9.3)."
            ),
        )

    if major == 15 and minor == 2:
        if build < EXCHANGE_SE_MIN_BUILD:
            return (
                True,
                RECOMMENDED_FIXED_VERSION,
                (
                    f"Microsoft Exchange Server 2019 build {ver_str} is within the affected "
                    f"2019 CU1-CU15 range for CVE-2026-145693 (CVSS 9.3)."
                ),
            )
        if version <= MAX_AFFECTED_SE_VERSION:
            return (
                True,
                RECOMMENDED_FIXED_VERSION,
                (
                    f"Microsoft Exchange Server Subscription Edition build {ver_str} "
                    f"(<= 15.02.2562.057) is vulnerable to CVE-2026-145693 (CVSS 9.3)."
                ),
            )
        return (
            False,
            RECOMMENDED_FIXED_VERSION,
            (
                f"Microsoft Exchange Server Subscription Edition build {ver_str} "
                f"exceeds affected ceiling 15.02.2562.057 (compliant for CVE-2026-145693)."
            ),
        )

    if (major, minor) >= (15, 3):
        return (
            False,
            RECOMMENDED_FIXED_VERSION,
            f"Microsoft Exchange Server build {ver_str} is above the affected 15.1/15.2 branches.",
        )

    return (
        False,
        RECOMMENDED_FIXED_VERSION,
        f"Microsoft Exchange Server build {ver_str} is outside the 2016/2019/SE affected branches.",
    )


class MicrosoftExchangeAuditPlugin(BasePlugin):
    name = "microsoft_exchange_cve_2026_145693_audit"
    description = (
        "Passive version compliance check for Microsoft Exchange Server 2016/2019/SE "
        "XSS spoofing vulnerability (CVE-2026-145693, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "microsoft_exchange_cve_2026_145693_audit",
            "description": (
                "Passive version compliance check for Microsoft Exchange Server 2016/2019/SE "
                "XSS spoofing vulnerability (CVE-2026-145693, CVSS 9.3)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-145693",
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

        for path in ("/owa/auth/logon.aspx", "/owa/", "/ecp/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,*/*",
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
                "x-owa-version" in lower_combined
                or "x-feserver" in lower_combined
                or "/owa/auth/" in lower_combined
                or "/owa/prem/" in lower_combined
                or "outlook web app" in lower_combined
                or "microsoft exchange" in lower_combined
            ):
                evidence.append(f"Microsoft Exchange OWA/ECP indicators detected on {path}")
                parsed = parse_exchange_version(combined)
                if parsed:
                    ver_str = format_exchange_version(parsed)
                    evidence.append(f"Exchange build version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("exchange_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied exchange_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(EXCHANGE_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Microsoft Exchange Server build version.",
                "remediation": (
                    "Verify the Exchange Server build locally (`Get-ExchangeServer | Format-List Name,AdminDisplayVersion`) "
                    f"and apply the December 2026 Security Update (Exchange SE > 15.02.2562.057)."
                ),
                "evidence": evidence,
            }

        parsed = parse_exchange_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(EXCHANGE_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Microsoft Exchange version format: '{raw_version}'.",
                "remediation": (
                    "Apply the December 2026 Microsoft Exchange Server Security Update "
                    f"(Subscription Edition > 15.02.2562.057)."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_exchange_version_vulnerable(parsed)
        ver_display = format_exchange_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(EXCHANGE_CVES),
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Microsoft Exchange Server to Subscription Edition {fixed} or later "
                    "(December 2026 Security Update). Migrate any Exchange Server 2016/2019 hosts "
                    "to a supported, patched Exchange Server Subscription Edition build."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(EXCHANGE_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Microsoft Exchange Server CVE-2026-145693 Passive Version Audit"
    )
    parser.add_argument("--target", required=True, help="Target Exchange HTTPS URL or hostname")
    parser.add_argument(
        "--version",
        dest="exchange_version",
        help="Override detected Exchange build (e.g. '15.02.2562.057' or 'Exchange 2019 CU15')",
    )
    args = parser.parse_args()
    opts = {"exchange_version": args.exchange_version} if args.exchange_version else {}
    print(MicrosoftExchangeAuditPlugin(args.target, opts).run_audit())
