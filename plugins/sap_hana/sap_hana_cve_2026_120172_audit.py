#!/usr/bin/env python3
"""
RTMS Audit Plugin — SAP HANA & Web Dispatcher EPP December 2026 Compliance Audit
Target CVEs:
  - CVE-2026-120172 (CVSS v3.1: 9.1, Critical): SAP HANA Network Protocol Handler
    (HDB 2.00) memory corruption via SQL port(s) causing indexserver crash and
    network receive buffer disclosure.
  - CVE-2026-120161 (CVSS v3.1: 9.0, Critical): Memory corruption in the SAP
    Extended Passport Protocol (EPP) processing library affecting SAP Web
    Dispatcher (7.22_EXT, 7.53, 7.54, 7.77, 7.93), HDB 2.00, CONTSERV 7.53,
    XS_ADVANCED_RUNTIME 1.00, and SAP_EXTENDED_APP_SERVICES 1.

Affected Components & Versions:
  - SAP HANA: HDB 2.00 (prior to December 2026 SAP Security Note revision, e.g., < 2.00.080)
  - SAP Web Dispatcher / EPP: WEBDISP 7.22_EXT, 7.53, 7.54, 7.77, 7.93,
    CONTSERV 7.53, XS_ADVANCED_RUNTIME 1.00, SAP_EXTENDED_APP_SERVICES 1

Strictly read-only passive version compliance check via supplied version string,
passive HTTP(S) banner/header inspection on SAP Web Dispatcher / XS Engine ports,
or passive TCP reachability check on SAP HANA SQL ports.
Does NOT send malformed EPP headers or SQL protocol fuzzing payloads.
"""

import argparse
import re
import socket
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


SAP_HANA_EPP_CVES: List[str] = ["CVE-2026-120172", "CVE-2026-120161"]

# Affected EPP branches for CVE-2026-120161
AFFECTED_WEBDISP_BRANCHES = {"7.22", "7.53", "7.54", "7.77", "7.93"}

# Minimum patched HDB 2.00 revision baseline for December 2026 SAP Security Patch Day
MIN_SAFE_HDB2_REV = 80
RECOMMENDED_HDB_FIXED = "HDB 2.00.080+ (Dec 2026 Security Note)"
RECOMMENDED_WEBDISP_FIXED = "Dec 2026 SAP Web Dispatcher / EPP Security Patch"

# Minimum patched Web Dispatcher patch levels for December 2026 EPP advisory
MIN_SAFE_WEBDISP_PL: Dict[str, int] = {
    "7.22": 1450,
    "7.53": 1450,
    "7.54": 550,
    "7.77": 750,
    "7.93": 350,
}


def parse_sap_hana_epp_version(
    text: str,
) -> Optional[Tuple[str, str, Optional[int]]]:
    """
    Parse a SAP HANA / Web Dispatcher / EPP component version string into
    (component_type, release_str, revision_or_patch_level).

    component_type is one of: 'hdb', 'webdisp', 'xsa', 'contserv', 'eas'.
    Examples:
      - 'HDB 2.00' -> ('hdb', '2.00', None)
      - 'HDB 2.00.079.00' -> ('hdb', '2.00', 79)
      - '2.00.080.00' -> ('hdb', '2.00', 80)
      - 'SAP Web Dispatcher/7.93.0 pl 310' -> ('webdisp', '7.93', 310)
      - 'WEBDISP 7.22_EXT' -> ('webdisp', '7.22', None)
      - 'CONTSERV 7.53' -> ('contserv', '7.53', None)
      - 'XS_ADVANCED_RUNTIME 1.00' -> ('xsa', '1.00', None)
      - 'SAP_EXTENDED_APP_SERVICES 1' -> ('eas', '1', None)
    """
    if not text:
        return None

    clean = text.strip()

    # 1. SAP HANA (HDB 2.00 / 2.00.079.00)
    m_hdb = re.search(
        r"(?:SAP\s+HANA|HDB)[\s/:_-]*(\d+\.\d{2})(?:\.0*(\d{1,4})(?:\.\d+)?)?",
        clean,
        re.IGNORECASE,
    )
    if m_hdb:
        rel = m_hdb.group(1)
        rev = int(m_hdb.group(2)) if m_hdb.group(2) is not None else None
        return ("hdb", rel, rev)

    m_hdb_bare = re.match(r"^\s*(2\.00)(?:\.0*(\d{1,4})(?:\.\d+)?)?\s*$", clean)
    if m_hdb_bare:
        rev = int(m_hdb_bare.group(2)) if m_hdb_bare.group(2) is not None else None
        return ("hdb", m_hdb_bare.group(1), rev)

    # 2. XS_ADVANCED_RUNTIME 1.00
    m_xsa = re.search(
        r"XS_ADVANCED_RUNTIME[\s/:_-]*(\d+\.\d{2})(?:[^\r\n0-9]+(?:pl|patch|rev)\s*[:=]?\s*(\d+))?",
        clean,
        re.IGNORECASE,
    )
    if m_xsa:
        pl = int(m_xsa.group(2)) if m_xsa.group(2) is not None else None
        return ("xsa", m_xsa.group(1), pl)

    # 3. SAP_EXTENDED_APP_SERVICES 1
    m_eas = re.search(
        r"SAP_EXTENDED_APP_SERVICES[\s/:_-]*(\d+(?:\.\d+)?)(?:[^\r\n0-9]+(?:pl|patch|rev)\s*[:=]?\s*(\d+))?",
        clean,
        re.IGNORECASE,
    )
    if m_eas:
        pl = int(m_eas.group(2)) if m_eas.group(2) is not None else None
        return ("eas", m_eas.group(1), pl)

    # 4. CONTSERV 7.53
    m_cs = re.search(
        r"CONTSERV[\s/:_-]*(\d+\.\d{2})(?:[^\r\n0-9]+(?:pl|patch|rev)\s*[:=]?\s*(\d+))?",
        clean,
        re.IGNORECASE,
    )
    if m_cs:
        pl = int(m_cs.group(2)) if m_cs.group(2) is not None else None
        return ("contserv", m_cs.group(1), pl)

    # 5. SAP Web Dispatcher / WEBDISP
    m_wd = re.search(
        r"(?:SAP\s+Web\s+Dispatcher|WEBDISP)[\s/:_-]*([789]\.\d{2})(?:_EXT|\.\d+)?(?:[^\r\n0-9]+(?:pl|patch(?:\s*level)?)\s*[:=]?\s*(\d+))?",
        clean,
        re.IGNORECASE,
    )
    if m_wd:
        pl = int(m_wd.group(2)) if m_wd.group(2) is not None else None
        return ("webdisp", m_wd.group(1), pl)

    return None


def is_sap_hana_epp_vulnerable(
    component: str, release: str, revision: Optional[int]
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate a parsed SAP HANA / Web Dispatcher EPP component against
    CVE-2026-120172 (CVSS 9.1) and CVE-2026-120161 (CVSS 9.0).
    Returns (is_vulnerable, matching_cves, max_cvss, fixed_str, reason).
    """
    if component == "hdb":
        if release == "2.00":
            if revision is None or revision < MIN_SAFE_HDB2_REV:
                ver_desc = f"HDB 2.00.{revision:03d}" if revision is not None else "HDB 2.00"
                return (
                    True,
                    ["CVE-2026-120172", "CVE-2026-120161"],
                    9.1,
                    RECOMMENDED_HDB_FIXED,
                    (
                        f"SAP HANA {ver_desc} is affected by CVE-2026-120172 (SQL network protocol "
                        f"handler memory corruption, CVSS 9.1) and CVE-2026-120161 (EPP memory "
                        f"corruption, CVSS 9.0) unless the December 2026 SAP Security Note is applied."
                    ),
                )
            return (
                False,
                [],
                0.0,
                RECOMMENDED_HDB_FIXED,
                f"SAP HANA HDB 2.00.{revision:03d} meets or exceeds patched revision baseline 2.00.{MIN_SAFE_HDB2_REV:03d}.",
            )
        return (
            False,
            [],
            0.0,
            RECOMMENDED_HDB_FIXED,
            f"SAP HANA HDB {release} is outside the affected HDB 2.00 release line.",
        )

    if component == "webdisp":
        if release in AFFECTED_WEBDISP_BRANCHES:
            min_pl = MIN_SAFE_WEBDISP_PL[release]
            if revision is None or revision < min_pl:
                ver_desc = f"WEBDISP {release} pl {revision}" if revision is not None else f"WEBDISP {release}"
                return (
                    True,
                    ["CVE-2026-120161"],
                    9.0,
                    f"{release} pl {min_pl}+",
                    (
                        f"SAP Web Dispatcher {ver_desc} is within the affected EPP processing "
                        f"branches for CVE-2026-120161 (CVSS 9.0; requires pl >= {min_pl})."
                    ),
                )
            return (
                False,
                [],
                0.0,
                f"{release} pl {min_pl}+",
                f"SAP Web Dispatcher {release} pl {revision} meets or exceeds December 2026 baseline pl {min_pl}.",
            )
        return (
            False,
            [],
            0.0,
            RECOMMENDED_WEBDISP_FIXED,
            f"SAP Web Dispatcher branch {release} is not listed in CVE-2026-120161.",
        )

    if component == "contserv" and release == "7.53":
        if revision is None or revision < MIN_SAFE_WEBDISP_PL["7.53"]:
            return (
                True,
                ["CVE-2026-120161"],
                9.0,
                RECOMMENDED_WEBDISP_FIXED,
                "SAP CONTSERV 7.53 is affected by CVE-2026-120161 (EPP memory corruption, CVSS 9.0).",
            )
        return (
            False,
            [],
            0.0,
            RECOMMENDED_WEBDISP_FIXED,
            f"SAP CONTSERV 7.53 pl {revision} meets December 2026 baseline.",
        )

    if component == "xsa" and release == "1.00":
        if revision is None:
            return (
                True,
                ["CVE-2026-120161"],
                9.0,
                RECOMMENDED_WEBDISP_FIXED,
                "SAP XS_ADVANCED_RUNTIME 1.00 is affected by CVE-2026-120161 (EPP memory corruption, CVSS 9.0).",
            )
        return (
            False,
            [],
            0.0,
            RECOMMENDED_WEBDISP_FIXED,
            f"SAP XS_ADVANCED_RUNTIME 1.00 patch {revision} verified.",
        )

    if component == "eas" and release in ("1", "1.0", "1.00"):
        if revision is None:
            return (
                True,
                ["CVE-2026-120161"],
                9.0,
                RECOMMENDED_WEBDISP_FIXED,
                "SAP_EXTENDED_APP_SERVICES 1 is affected by CVE-2026-120161 (EPP memory corruption, CVSS 9.0).",
            )
        return (
            False,
            [],
            0.0,
            RECOMMENDED_WEBDISP_FIXED,
            f"SAP_EXTENDED_APP_SERVICES 1 patch {revision} verified.",
        )

    return (
        False,
        [],
        0.0,
        RECOMMENDED_HDB_FIXED,
        f"SAP component {component} {release} is not affected by CVE-2026-120172 / CVE-2026-120161.",
    )


class SapHanaEppAuditPlugin(BasePlugin):
    name = "sap_hana_cve_2026_120172_audit"
    description = (
        "Passive version compliance check for SAP HANA HDB 2.00 SQL protocol handler "
        "and SAP Web Dispatcher EPP memory corruption flaws (CVE-2026-120172 / CVE-2026-120161, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "sap_hana_cve_2026_120172_audit",
            "description": (
                "Passive version compliance check for SAP HANA HDB 2.00 SQL protocol handler "
                "and SAP Web Dispatcher EPP memory corruption flaws (CVE-2026-120172 / CVE-2026-120161, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-120172, CVE-2026-120161",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "http" if port in (80, 8000, 8080) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _extract_host(self) -> str:
        t = self.target.strip()
        t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
        t = t.split("/")[0]
        return t.split(":")[0]

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/sap/public/ping", "/sap/hana/xs/formLogin/login.html", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,text/plain,*/*",
                },
                method="GET",
            )
            headers_blob = ""
            body = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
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
                "sap web dispatcher" in lower_combined
                or "sap hana" in lower_combined
                or "sap-server" in lower_combined
                or "hdb 2.00" in lower_combined
                or "xs_advanced_runtime" in lower_combined
            ):
                evidence.append(f"SAP HANA / Web Dispatcher indicators detected on {path}")
                parsed = parse_sap_hana_epp_version(combined)
                if parsed:
                    comp, rel, rev = parsed
                    if comp == "hdb":
                        ver_str = f"HDB {rel}.{rev:03d}" if rev is not None else f"HDB {rel}"
                    elif comp == "webdisp":
                        ver_str = f"WEBDISP {rel} pl {rev}" if rev is not None else f"WEBDISP {rel}"
                    else:
                        ver_str = f"{comp.upper()} {rel}"
                    evidence.append(f"SAP component version extracted from {path}: {ver_str}")
                    return ver_str, evidence

        # Passive TCP reachability check on SAP HANA SQL port (no payload sent)
        sql_port = int(self.options.get("sql_port", 30015))
        host = self._extract_host()
        if host:
            try:
                sock = socket.create_connection((host, sql_port), timeout=min(timeout, 4))
                sock.close()
                evidence.append(
                    f"SAP HANA SQL port {host}:{sql_port} is TCP-reachable (verify HDB 2.00 patch revision locally)."
                )
            except Exception as e:
                evidence.append(f"Passive TCP check {host}:{sql_port} did not connect: {e}")

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = (
            self.options.get("sap_version")
            or self.options.get("hana_version")
            or self.options.get("version")
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied sap_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_HANA_EPP_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine SAP HANA or Web Dispatcher version.",
                "remediation": (
                    "Verify the SAP HANA revision (`HDB version`) and SAP Web Dispatcher kernel "
                    "patch level locally, apply the December 2026 SAP Security Notes for "
                    "CVE-2026-120172 and CVE-2026-120161, and restrict network access to SAP HANA SQL ports."
                ),
                "evidence": evidence,
            }

        parsed = parse_sap_hana_epp_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(SAP_HANA_EPP_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized SAP HANA / Web Dispatcher version format: '{raw_version}'.",
                "remediation": (
                    "Provide a recognized version string (e.g. 'HDB 2.00.079.00' or 'SAP Web Dispatcher/7.93 pl 310') "
                    "and apply December 2026 SAP Security Notes."
                ),
                "evidence": evidence,
            }

        comp, rel, rev = parsed
        vuln, matching_cves, max_cvss, fixed, reason = is_sap_hana_epp_vulnerable(comp, rel, rev)
        if comp == "hdb":
            ver_display = f"HDB {rel}.{rev:03d}" if rev is not None else f"HDB {rel}"
        elif comp == "webdisp":
            ver_display = f"WEBDISP {rel} pl {rev}" if rev is not None else f"WEBDISP {rel}"
        else:
            ver_display = f"{comp.upper()} {rel}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matching_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Apply the December 2026 SAP Security Notes ({fixed}), restrict external network "
                    "access to SAP HANA SQL ports (3xx13/3xx15), and disable unnecessary EPP header processing."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(SAP_HANA_EPP_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SAP HANA & Web Dispatcher EPP CVE-2026-120172 / CVE-2026-120161 Passive Audit"
    )
    parser.add_argument("--target", required=True, help="Target SAP HANA / Web Dispatcher URL or hostname")
    parser.add_argument(
        "--version",
        dest="sap_version",
        help="Override detected version (e.g. 'HDB 2.00.079.00' or 'SAP Web Dispatcher/7.93 pl 310')",
    )
    args = parser.parse_args()
    opts = {"sap_version": args.sap_version} if args.sap_version else {}
    print(SapHanaEppAuditPlugin(args.target, opts).run_audit())
