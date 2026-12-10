#!/usr/bin/env python3
"""
RTMS Audit Plugin — PaperCut NG/MF & Print Deploy Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-94182 (CVSS v4.0: 9.3, Critical): Weak authentication in PaperCut NG/MF
    XML-RPC system affecting PaperCut NG/MF 26.0.0 before 26.0.7 and versions before 25.0.14.
  - CVE-2026-85099 (CVSS v4.0: 9.2, Critical): Authentication bypass in PaperCut NG/MF
    multi-server synchronization affecting PaperCut NG/MF 26.0.0 before 26.0.5,
    25.0.0 before 25.0.13, and versions before 24.1.10.
  - CVE-2026-6894 (CVSS v4.0: 9.0, Critical): Missing cryptographic signature verification
    in PaperCut NG/MF Print Deploy update synchronization affecting Print Deploy Server
    before 1.10.4437 and Print Deploy Client before build 3104.

Affected Versions:
  - PaperCut NG/MF: < 25.0.14 and 26.0.0 to < 26.0.7 (CVE-2026-94182)
  - PaperCut NG/MF: < 24.1.10, 25.0.0 to < 25.0.13, and 26.0.0 to < 26.0.5 (CVE-2026-85099)
  - PaperCut Print Deploy Server: < 1.10.4437 (CVE-2026-6894)
  - PaperCut Print Deploy Client: < 3104 (CVE-2026-6894)

Fixed Versions:
  - PaperCut NG/MF: 26.0.7+ (26.x branch), 25.0.14+ (25.x branch)
  - PaperCut Print Deploy Server: 1.10.4437+ / Print Deploy Client: 3104+

Strictly read-only passive version compliance check via public PaperCut NG/MF HTTP(S)
web metadata or supplied version strings. Does NOT invoke XML-RPC methods, authenticate,
or alter server/client state.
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


PAPERCUT_CVES: List[str] = [
    "CVE-2026-94182",
    "CVE-2026-85099",
    "CVE-2026-6894",
]

FIXED_NGMF_26: Tuple[int, int, int] = (26, 0, 7)
FIXED_NGMF_25: Tuple[int, int, int] = (25, 0, 14)
FIXED_SYNC_26: Tuple[int, int, int] = (26, 0, 5)
FIXED_SYNC_25: Tuple[int, int, int] = (25, 0, 13)
FIXED_SYNC_24: Tuple[int, int, int] = (24, 1, 10)
FIXED_PRINT_DEPLOY_SERVER: Tuple[int, int, int] = (1, 10, 4437)
FIXED_PRINT_DEPLOY_CLIENT_BUILD: int = 3104


def parse_papercut_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a PaperCut NG/MF version string into (major, minor, patch).
    Examples:
      - '26.0.6' -> (26, 0, 6)
      - 'PaperCut MF 25.0.12 (Build 71234)' -> (25, 0, 12)
      - 'PaperCut NG v24.1.9' -> (24, 1, 9)
      - '"version": "26.0.4"' -> (26, 0, 4)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"papercut(?:\s+(?:ng|mf|ng/mf|application\s+server))?[\s/:_-]+v?(\d{2})\.(\d+)\.(\d+)",
        r'["\'](?:papercut_?version|applicationVersion|version)["\']\s*:\s*["\']v?(\d{2})\.(\d+)\.(\d+)',
        r"papercut[^\n]{0,60}[?&]v=(\d{2})\.(\d+)\.(\d+)",
        r"^\s*v?(\d{2})\.(\d+)\.(\d+)(?:[\s._-].*)?$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def parse_print_deploy_server_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a PaperCut Print Deploy Server version string into (major, minor, build).
    Examples:
      - '1.10.4436' -> (1, 10, 4436)
      - 'Print Deploy 1.10.4437' -> (1, 10, 4437)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"print\s*deploy(?:\s+server)?[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:print_?deploy_?version|serverVersion)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def parse_print_deploy_client_build(text: str) -> Optional[int]:
    """
    Parse a PaperCut Print Deploy Client version/build string into an integer build number.
    Examples:
      - '3103' -> 3103
      - 'v3104' -> 3104
      - 'Print Deploy Client 3099' -> 3099
      - '2026.1.3103' -> 3103
    """
    if not text:
        return None

    clean = text.strip()
    m_dotted = re.search(r"^\s*v?\d+\.\d+\.(\d{3,6})\s*$", clean, re.IGNORECASE)
    if m_dotted:
        return int(m_dotted.group(1))
    m_labeled = re.search(r"print\s*deploy\s*client[\s/:_-]+v?(?:\d+\.\d+\.)?(\d{3,6})", clean, re.IGNORECASE)
    if m_labeled:
        return int(m_labeled.group(1))
    m_plain = re.search(r"^\s*v?(\d{3,6})\s*$", clean, re.IGNORECASE)
    if m_plain:
        return int(m_plain.group(1))
    return None


def is_papercut_ngmf_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, List[str], str, float, str]:
    """
    Evaluate a PaperCut NG/MF version tuple against CVE-2026-94182 and CVE-2026-85099.
    Returns (is_vulnerable, matching_cves, fixed_version, max_cvss, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    matched: List[str] = []
    max_cvss = 0.0

    # CVE-2026-94182 (CVSS 9.3): 26.0.0 <= v < 26.0.7 OR v < 25.0.14
    if ((26, 0, 0) <= version < FIXED_NGMF_26) or (version < FIXED_NGMF_25):
        matched.append("CVE-2026-94182")
        max_cvss = max(max_cvss, 9.3)

    # CVE-2026-85099 (CVSS 9.2): 26.0.0 <= v < 26.0.5 OR 25.0.0 <= v < 25.0.13 OR v < 24.1.10
    if (
        ((26, 0, 0) <= version < FIXED_SYNC_26)
        or ((25, 0, 0) <= version < FIXED_SYNC_25)
        or (version < FIXED_SYNC_24)
    ):
        matched.append("CVE-2026-85099")
        max_cvss = max(max_cvss, 9.2)

    if version >= (26, 0, 0):
        fixed = "26.0.7"
    else:
        fixed = "25.0.14 (or 26.0.7+)"

    if matched:
        return (
            True,
            matched,
            fixed,
            max_cvss,
            (
                f"PaperCut NG/MF {ver_str} is affected by {', '.join(matched)} "
                f"(XML-RPC weak authentication / multi-server synchronization auth bypass; "
                f"fixed in {fixed})."
            ),
        )

    return (
        False,
        [],
        "26.0.7",
        0.0,
        (
            f"PaperCut NG/MF {ver_str} is outside the affected ranges for "
            "CVE-2026-94182 and CVE-2026-85099."
        ),
    )


def is_print_deploy_vulnerable(
    server_version: Optional[Tuple[int, int, int]] = None,
    client_build: Optional[int] = None,
) -> Tuple[bool, List[str], str, float, str]:
    """
    Evaluate PaperCut Print Deploy Server and/or Client versions against CVE-2026-6894.
    Returns (is_vulnerable, matching_cves, fixed_version, cvss, reason).
    """
    reasons: List[str] = []
    vulnerable = False

    if server_version is not None:
        sv_str = f"{server_version[0]}.{server_version[1]}.{server_version[2]}"
        if server_version < FIXED_PRINT_DEPLOY_SERVER:
            vulnerable = True
            reasons.append(
                f"Print Deploy Server {sv_str} (< 1.10.4437) is affected by CVE-2026-6894 "
                "(missing cryptographic signature verification on update manifests)."
            )
        else:
            reasons.append(
                f"Print Deploy Server {sv_str} meets or exceeds patched release 1.10.4437."
            )

    if client_build is not None:
        if client_build < FIXED_PRINT_DEPLOY_CLIENT_BUILD:
            vulnerable = True
            reasons.append(
                f"Print Deploy Client build {client_build} (< 3104) is affected by CVE-2026-6894 "
                "(missing cryptographic signature verification on update packages)."
            )
        else:
            reasons.append(
                f"Print Deploy Client build {client_build} meets or exceeds patched build 3104."
            )

    if vulnerable:
        return True, ["CVE-2026-6894"], "Print Deploy Server 1.10.4437+ / Client 3104+", 9.0, " ".join(reasons)

    return False, [], "Print Deploy Server 1.10.4437+ / Client 3104+", 0.0, " ".join(reasons)


class PaperCutNGMFAuditPlugin(BasePlugin):
    name = "papercut_ngmf_cve_2026_94182_audit"
    description = (
        "Passive version compliance check for PaperCut NG/MF and Print Deploy authentication "
        "and update verification flaws (CVE-2026-94182 / CVE-2026-85099 / CVE-2026-6894, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "papercut_ngmf_cve_2026_94182_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-94182, CVE-2026-85099, CVE-2026-6894",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 9192))
        scheme = "http" if port in (80, 9191, 9173) and not self.options.get("ssl", False) else "https"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_versions(
        self, base_url: str, timeout: int
    ) -> Tuple[Optional[str], Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        detected_ngmf: Optional[str] = None
        detected_pd: Optional[str] = None

        for path in ("/app", "/user", "/admin", "/api/health", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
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
            lower = combined.lower()
            if "papercut" in lower or "print deploy" in lower:
                evidence.append(f"PaperCut indicators detected on {path}")
                if not detected_ngmf:
                    parsed_ngmf = parse_papercut_version(combined)
                    if parsed_ngmf:
                        detected_ngmf = f"{parsed_ngmf[0]}.{parsed_ngmf[1]}.{parsed_ngmf[2]}"
                        evidence.append(f"PaperCut NG/MF version extracted from {path}: {detected_ngmf}")
                if not detected_pd and "print deploy" in lower:
                    parsed_pd = parse_print_deploy_server_version(combined)
                    if parsed_pd:
                        detected_pd = f"{parsed_pd[0]}.{parsed_pd[1]}.{parsed_pd[2]}"
                        evidence.append(f"Print Deploy Server version extracted from {path}: {detected_pd}")
                if detected_ngmf:
                    break

        return detected_ngmf, detected_pd, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_ngmf = self.options.get("papercut_version") or self.options.get("version")
        raw_pd_server = self.options.get("print_deploy_version")
        raw_pd_client = self.options.get("print_deploy_client_version")
        evidence: List[str] = []

        if raw_ngmf:
            evidence.append(f"Using supplied papercut_version option: {raw_ngmf}")
        if raw_pd_server:
            evidence.append(f"Using supplied print_deploy_version option: {raw_pd_server}")
        if raw_pd_client:
            evidence.append(f"Using supplied print_deploy_client_version option: {raw_pd_client}")

        if not raw_ngmf and not raw_pd_server and not raw_pd_client:
            raw_ngmf, raw_pd_server, probe_ev = self._probe_versions(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_ngmf and not raw_pd_server and not raw_pd_client:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PAPERCUT_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine PaperCut NG/MF or Print Deploy version.",
                "remediation": (
                    "Check installed versions in the PaperCut Admin interface (About) and "
                    "Print Deploy console, then upgrade PaperCut NG/MF to 26.0.7+ (or 25.0.14+) "
                    "and Print Deploy Server to 1.10.4437+ / Client to build 3104+."
                ),
                "evidence": evidence,
            }

        parsed_ngmf = parse_papercut_version(str(raw_ngmf)) if raw_ngmf else None
        parsed_pd_server = parse_print_deploy_server_version(str(raw_pd_server)) if raw_pd_server else None
        parsed_pd_client = parse_print_deploy_client_build(str(raw_pd_client)) if raw_pd_client else None

        if (raw_ngmf and not parsed_ngmf) or (raw_pd_server and not parsed_pd_server) or (
            raw_pd_client and parsed_pd_client is None
        ):
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PAPERCUT_CVES),
                "severity": "INFO",
                "finding": (
                    "Unrecognized PaperCut version format supplied "
                    f"(ngmf={raw_ngmf!r}, print_deploy={raw_pd_server!r}, client={raw_pd_client!r})."
                ),
                "remediation": (
                    "Supply a valid PaperCut NG/MF version (e.g. 26.0.6), Print Deploy Server version "
                    "(e.g. 1.10.4436), or Print Deploy Client build (e.g. 3103)."
                ),
                "evidence": evidence,
            }

        matched_cves: List[str] = []
        findings: List[str] = []
        fixed_parts: List[str] = []
        detected_parts: List[str] = []
        max_cvss = 0.0

        if parsed_ngmf:
            ver_str = f"{parsed_ngmf[0]}.{parsed_ngmf[1]}.{parsed_ngmf[2]}"
            detected_parts.append(f"PaperCut NG/MF {ver_str}")
            v_ngmf, cves_ngmf, fixed_ngmf, cvss_ngmf, reason_ngmf = is_papercut_ngmf_vulnerable(parsed_ngmf)
            findings.append(reason_ngmf)
            if v_ngmf:
                matched_cves.extend(cves_ngmf)
                fixed_parts.append(f"PaperCut NG/MF {fixed_ngmf}")
                max_cvss = max(max_cvss, cvss_ngmf)

        if parsed_pd_server or parsed_pd_client is not None:
            if parsed_pd_server:
                detected_parts.append(
                    f"Print Deploy Server {parsed_pd_server[0]}.{parsed_pd_server[1]}.{parsed_pd_server[2]}"
                )
            if parsed_pd_client is not None:
                detected_parts.append(f"Print Deploy Client {parsed_pd_client}")
            v_pd, cves_pd, fixed_pd, cvss_pd, reason_pd = is_print_deploy_vulnerable(
                parsed_pd_server, parsed_pd_client
            )
            findings.append(reason_pd)
            if v_pd:
                matched_cves.extend(cves_pd)
                fixed_parts.append(fixed_pd)
                max_cvss = max(max_cvss, cvss_pd)

        detected_display = "; ".join(detected_parts)

        if matched_cves:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": detected_display,
                "fixed_version": "; ".join(fixed_parts),
                "finding": " ".join(findings),
                "remediation": (
                    "Upgrade PaperCut NG/MF to 26.0.7+ (or 25.0.14+ on the 25.x branch) and "
                    "Print Deploy Server to 1.10.4437+ / Client to build 3104+. Restrict XML-RPC "
                    "and Site Server synchronization traffic to trusted internal networks and "
                    "enable strict TLS certificate validation for Print Deploy."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(PAPERCUT_CVES),
            "severity": "NONE",
            "detected_version": detected_display,
            "fixed_version": "PaperCut NG/MF 26.0.7+ / 25.0.14+; Print Deploy 1.10.4437+ / Client 3104+",
            "finding": " ".join(findings),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="PaperCut NG/MF & Print Deploy CVE-2026-94182 / CVE-2026-85099 / CVE-2026-6894 Passive Audit"
    )
    parser.add_argument("--target", required=True, help="Target PaperCut URL or hostname")
    parser.add_argument(
        "--version",
        dest="papercut_version",
        help="Override detected PaperCut NG/MF version (e.g. 26.0.6)",
    )
    parser.add_argument(
        "--print-deploy-version",
        dest="print_deploy_version",
        help="Override detected Print Deploy Server version (e.g. 1.10.4436)",
    )
    parser.add_argument(
        "--print-deploy-client-version",
        dest="print_deploy_client_version",
        help="Override detected Print Deploy Client build (e.g. 3103)",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.papercut_version:
        opts["papercut_version"] = args.papercut_version
    if args.print_deploy_version:
        opts["print_deploy_version"] = args.print_deploy_version
    if args.print_deploy_client_version:
        opts["print_deploy_client_version"] = args.print_deploy_client_version
    print(PaperCutNGMFAuditPlugin(args.target, opts).run_audit())
