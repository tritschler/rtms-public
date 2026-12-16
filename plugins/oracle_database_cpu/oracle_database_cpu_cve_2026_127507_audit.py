#!/usr/bin/env python3
"""
RTMS Audit Plugin — Oracle Database Server & Autonomous Database Serverless CPU Audit
Target CVEs (Oracle Critical Patch Update — 3 Critical CVEs, CVSS v3.1: 9.1–9.9):
  - CVE-2026-127507 (CVSS v3.1: 9.8, Critical): Oracle Database Server (XML Database),
    unauthenticated network exposure via HTTPS.
      * Affected: 19.3–19.32, 21.3–21.24, 23.4.0–23.26.3
  - CVE-2026-127506 (CVSS v3.1: 9.9, Critical): Oracle Database Server (Oracle Text),
    Create Session privilege via Oracle Net with Scope Changed.
      * Affected: 19.3–19.33, 21.3–21.24, 23.4.0–23.26.4
  - CVE-2026-127505 (CVSS v3.1: 9.1, Critical): Oracle Autonomous Database Serverless
    (ADBS Docker Image), high-privileged access via Oracle Net with Scope Changed.
      * Affected: 26.9.4.1-26ai, 26.9.4.2

Strictly read-only passive version check via supplied inventory version (`--version`)
or public HTTP/HTTPS EM Express / ORDS banner inspection (`/em`, `/ords/`, `/`).
Never authenticates to Oracle Net, executes SQL, or modifies database state.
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


ORACLE_DB_CPU_CVES: List[str] = [
    "CVE-2026-127507",
    "CVE-2026-127506",
    "CVE-2026-127505",
]


def parse_oracle_db_version(text: str) -> Optional[Tuple[int, int, int, int, str]]:
    """
    Parse an Oracle Database Server or ADBS version string into
    (v1, v2, v3, v4, product_hint).
    Examples:
      - '19.32' -> (19, 32, 0, 0, 'db')
      - '19.33.0' -> (19, 33, 0, 0, 'db')
      - '21.24' -> (21, 24, 0, 0, 'db')
      - '23.26.4' -> (23, 26, 4, 0, 'db')
      - '26.9.4.1-26ai' -> (26, 9, 4, 1, 'adbs')
      - '26.9.4.2' -> (26, 9, 4, 2, 'adbs')
    """
    if not text:
        return None

    clean = text.strip()
    lower = clean.lower()
    hint = "adbs" if ("adbs" in lower or "autonomous" in lower or "26ai" in lower) else "db"

    patterns = [
        r"(?:Oracle\s+(?:Database(?:\s+Server|\s+19c|\s+21c|\s+23ai)?|Autonomous\s+Database\s+Serverless)|ADBS|TNSLSNR\s+for\s+[^:]+:\s*Version)[^0-9\r\n]{1,35}v?(19|21|23|26)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?",
        r"^\s*v?(19|21|23|26)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-._][0-9a-zA-Z]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            v1 = int(m.group(1))
            v2 = int(m.group(2))
            v3 = int(m.group(3) or 0)
            v4 = int(m.group(4) or 0)
            if v1 == 26:
                hint = "adbs"
            return (v1, v2, v3, v4, hint)
    return None


def format_oracle_db_version(v1: int, v2: int, v3: int, v4: int) -> str:
    if v4 > 0 or v1 == 26:
        return f"{v1}.{v2}.{v3}.{v4}"
    if v3 > 0 or v1 == 23:
        return f"{v1}.{v2}.{v3}"
    return f"{v1}.{v2}"


def evaluate_oracle_db_version(
    v1: int,
    v2: int,
    v3: int = 0,
    v4: int = 0,
    product_hint: str = "db",
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate Oracle Database Server / ADBS version against the 3 critical CPU CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver = (v1, v2, v3, v4)
    disp = format_oracle_db_version(v1, v2, v3, v4)
    matched: List[str] = []

    if v1 == 26 or product_hint == "adbs":
        if ver in ((26, 9, 4, 1), (26, 9, 4, 2)):
            matched.append("CVE-2026-127505")
            return (
                True,
                matched,
                9.1,
                "26.9.4.3+ (Oracle CPU ADBS Docker Image)",
                f"Oracle Autonomous Database Serverless {disp} is affected by CVE-2026-127505 (CVSS v3.1: 9.1).",
            )
        return (
            False,
            [],
            0.0,
            "26.9.4.3+",
            f"Oracle Autonomous Database Serverless {disp} is outside the CVE-2026-127505 affected versions (26.9.4.1-26ai, 26.9.4.2).",
        )

    # CVE-2026-127507 (XML Database, CVSS 9.8): 19.3-19.32, 21.3-21.24, 23.4.0-23.26.3
    if (
        (v1 == 19 and (19, 3, 0, 0) <= ver <= (19, 32, 99, 99))
        or (v1 == 21 and (21, 3, 0, 0) <= ver <= (21, 24, 99, 99))
        or (v1 == 23 and (23, 4, 0, 0) <= ver <= (23, 26, 3, 99))
    ):
        matched.append("CVE-2026-127507")

    # CVE-2026-127506 (Oracle Text, CVSS 9.9): 19.3-19.33, 21.3-21.24, 23.4.0-23.26.4
    if (
        (v1 == 19 and (19, 3, 0, 0) <= ver <= (19, 33, 99, 99))
        or (v1 == 21 and (21, 3, 0, 0) <= ver <= (21, 24, 99, 99))
        or (v1 == 23 and (23, 4, 0, 0) <= ver <= (23, 26, 4, 99))
    ):
        matched.append("CVE-2026-127506")

    fixed_map = {19: "19.34+ (Oracle CPU RU)", 21: "21.25+ (Oracle CPU RU)", 23: "23.26.5+ (Oracle CPU RU)"}
    fixed = fixed_map.get(v1, "Latest Oracle Database Release Update (CPU)")

    if matched:
        max_cvss = 9.9 if "CVE-2026-127506" in matched else 9.8
        return (
            True,
            matched,
            max_cvss,
            fixed,
            f"Oracle Database Server {disp} is affected by {', '.join(matched)} (CVSS v3.1 up to {max_cvss}; apply {fixed}).",
        )

    return (
        False,
        [],
        0.0,
        fixed,
        f"Oracle Database Server {disp} is outside the affected ranges for CVE-2026-127507 and CVE-2026-127506.",
    )


class OracleDatabaseCPUAuditPlugin(BasePlugin):
    name = "oracle_database_cpu_cve_2026_127507_audit"
    description = (
        "Passive version compliance check for Oracle Database Server (XML Database & Oracle Text) "
        "and Autonomous Database Serverless CPU advisories "
        "(CVE-2026-127507 / CVE-2026-127506 / CVE-2026-127505, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "oracle_database_cpu_cve_2026_127507_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(ORACLE_DB_CPU_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 5500))
        scheme = "https" if port in (443, 5500, 5502, 8443) or self.options.get("ssl", True) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively inspect Oracle EM Express / ORDS HTTP banners."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/em", "/ords/", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,application/json,*/*"},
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
            if "oracle" in combined.lower():
                parsed = parse_oracle_db_version(combined)
                if parsed:
                    ver_str = format_oracle_db_version(parsed[0], parsed[1], parsed[2], parsed[3])
                    evidence.append(f"Passively extracted Oracle Database version from {url}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Oracle HTTP fingerprint observed at {url}, but exact Release Update version not exposed.")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("oracle_version") or self.options.get("version")
        product_opt = str(self.options.get("product") or "").strip().lower()
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied oracle_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ORACLE_DB_CPU_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Oracle Database Release Update version "
                    "(provide --version from DBA_REGISTRY_SQLPATCH / opatch lsinventory)."
                ),
                "remediation": (
                    "Apply the Oracle Critical Patch Update Release Update (19.34+, 21.25+, 23.26.5+, "
                    "or updated ADBS Docker Image > 26.9.4.2)."
                ),
                "evidence": evidence,
            }

        parsed = parse_oracle_db_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ORACLE_DB_CPU_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Oracle Database version format: '{raw_version}'.",
                "remediation": "Apply the latest Oracle Database Critical Patch Update Release Update.",
                "evidence": evidence,
            }

        v1, v2, v3, v4, hint = parsed
        if product_opt in ("adbs", "autonomous"):
            hint = "adbs"
        elif product_opt in ("db", "database"):
            hint = "db"

        vuln, matched_cves, max_cvss, fixed, reason = evaluate_oracle_db_version(v1, v2, v3, v4, product_hint=hint)
        ver_display = format_oracle_db_version(v1, v2, v3, v4)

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
                "finding": reason,
                "remediation": (
                    f"Apply the latest Oracle Critical Patch Update ({fixed}), restrict HTTPS access "
                    "to Oracle XML Database (XDB), and enforce least privilege on Oracle Net / Create Session."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ORACLE_DB_CPU_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Oracle Database Server & ADBS CPU Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL, hostname, or database asset identifier")
    parser.add_argument("--version", dest="oracle_version", help="Oracle DB/ADBS version (e.g. 19.32, 23.26.4, 26.9.4.2)")
    parser.add_argument("--product", choices=["db", "adbs"], help="Optional explicit product selector")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.oracle_version:
        opts["oracle_version"] = args.oracle_version
    if args.product:
        opts["product"] = args.product
    print(OracleDatabaseCPUAuditPlugin(args.target, opts).run_audit())
