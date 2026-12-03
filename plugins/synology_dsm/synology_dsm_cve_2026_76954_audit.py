"""
synology_dsm_cve_2026_76954_audit.py

Standalone Defensive Version Compliance Tool & External Plugin for RTMS Suite.
Performs passive, read-only HTTP/HTTPS web desktop metadata and public API version
verification for Synology DiskStation Manager (DSM), Synology Central Management
System (CMS), and Synology MailPlus Server to verify patch compliance against 9 critical CVEs:
  - CVE-2026-13136 (CVSS 10.0 Critical): Incorrect authorization in Synology MailPlus Server
    (< 4.0.1-21663 and < 4.0.1-31663).
  - CVE-2025-15660 (CVSS 9.6 Critical): Weak PRNG in Redis component of Synology MailPlus Server
    (< 4.0.0-21657 and < 4.0.0-31657).
  - CVE-2026-18919, CVE-2026-19214, CVE-2026-19215, CVE-2026-19216 (CVSS 9.9 Critical):
    SQL injection vulnerabilities in Synology DSM Central Management System package
    (< 2.1.5-0744, < 3.1.2-1025, < 3.2.1-1259).
  - CVE-2026-13660 (CVSS 9.6 Critical): Missing authorization in Synology DSM Central Management
    System package (< 3.2.0-1257).
  - CVE-2026-120382 (CVSS 9.8 Critical): Improper neutralization of argument delimiters
    in a command in the Synology DSM OAuth API.
  - CVE-2026-76954 (CVSS 9.8 Critical): Improper neutralization of special elements
    used in an SQL command (SQL Injection) in the Synology DSM Auth API.

Affected Versions:
  - Synology DSM OS:
    * < 7.1.1-42962-10, 7.2.1 < 7.2.1-69057-14, 7.2.2 < 7.2.2-72806-11,
      7.3.x < 7.3.2-86009-6, 7.4.x < 7.4.1-90080-2
  - Synology Central Management System (CMS):
    * < 2.1.5-0744, < 3.1.2-1025, < 3.2.0-1257, < 3.2.1-1259 (Fixed in 3.2.1-1259+)
  - Synology MailPlus Server:
    * < 4.0.1-21663 (2xxxx build train) and < 4.0.1-31663 (3xxxx build train)

License: MIT
SPDX-License-Identifier: MIT
Copyright (c) 2026 RTMS Project Contributors / 3TS Consulting SRL
"""

import socket
import ssl
import http.client
import re
import logging
from typing import Dict, Any, List, Optional, Tuple

try:
    from base_plugin import BasePlugin
except ImportError:
    class BasePlugin:  # type: ignore
        def __init__(self):
            self.info: Dict[str, Any] = {}

        def format_result(self, status: str, proof: str = "", details: str = "") -> Dict[str, Any]:
            return {
                "plugin": self.info.get("name", "Unknown"),
                "severity": self.info.get("severity", "Info"),
                "status": status,
                "proof": proof,
                "details": details,
            }

        def execute(self, target_ip: str, target_services: Any, credentials: Any = None) -> Dict[str, Any]:
            if hasattr(self, "check_requirements") and not self.check_requirements(target_ip, target_services):
                return self.format_result("Skipped", details="Requirements not met (no target Synology DSM ports found).")
            try:
                return self.run_audit(target_ip, target_services, credentials)
            except Exception as e:
                return self.format_result("Error", details=str(e))

logger = logging.getLogger(__name__)

DEFAULT_DSM_PORTS = [5000, 5001, 443, 80]
SSL_PORTS = {443, 5001, 8443}


def parse_synology_dsm_version(text: str) -> Optional[Tuple[int, int, int, int, int, str]]:
    """
    Extracts Synology DSM version tuple (major, minor, micro, build, update_num, raw_str)
    from web portal HTML, static asset query strings, or API metadata.
    Examples:
      - '7.2.1-69057-12' -> (7, 2, 1, 69057, 12, '7.2.1-69057-12')
      - 'DSM 7.2.2-72806 Update 9' -> (7, 2, 2, 72806, 9, '7.2.2-72806-9')
      - 'v=7.4.1-90080' -> (7, 4, 1, 90080, 0, '7.4.1-90080-0')
    """
    if not text:
        return None

    patterns = [
        r"\b([67])\.([0-9]+)\.([0-9]+)-([0-9]{5,6})(?:-(?:Update\s*)?([0-9]+)|\s+Update\s+([0-9]+))?\b",
        r"(?:dsm_version|version_string|fullversion)\s*[:=]\s*[\"']?v?([67])\.([0-9]+)\.([0-9]+)-([0-9]{5,6})(?:-([0-9]+))?",
    ]

    for pat in patterns:
        match = re.search(pat, text, re.IGNORECASE)
        if match:
            major = int(match.group(1))
            minor = int(match.group(2))
            micro = int(match.group(3))
            build = int(match.group(4))
            upd_str = match.group(5) or (match.group(6) if match.lastindex and match.lastindex >= 6 else None)
            update_num = int(upd_str) if upd_str is not None else 0
            ver_str = f"{major}.{minor}.{micro}-{build}-{update_num}"
            return major, minor, micro, build, update_num, ver_str

    return None


def parse_synology_package_version(text: str) -> Optional[Tuple[int, int, int, int, str]]:
    """
    Extracts a Synology package version tuple (major, minor, micro, build, raw_str)
    for Central Management System (e.g. '3.2.0-1256', '2.1.5-0744') or
    MailPlus Server (e.g. '4.0.1-21662', '4.0.0-31656').
    """
    if not text:
        return None

    patterns = [
        r"(?:cms|central\s+management\s+system|mailplus(?:\s+server)?|version|v)\s*[:=/]?\s*([1-5])\.([0-9]+)\.([0-9]+)-([0-9]{4,5})\b",
        r"\b([1-5])\.([0-9]+)\.([0-9]+)-([0-9]{4,5})\b",
    ]

    for pat in patterns:
        match = re.search(pat, text, re.IGNORECASE)
        if match:
            major = int(match.group(1))
            minor = int(match.group(2))
            micro = int(match.group(3))
            build_raw = match.group(4)
            build = int(build_raw)
            ver_str = f"{major}.{minor}.{micro}-{build_raw}"
            return major, minor, micro, build, ver_str

    return None


def is_synology_cms_version_vulnerable(
    major: int, minor: int, micro: int, build: int, raw_str: str = ""
) -> Tuple[bool, str]:
    """
    Evaluates whether a Synology Central Management System (CMS) package version is affected by:
      - CVE-2026-18919, CVE-2026-19214, CVE-2026-19215, CVE-2026-19216 (CVSS 9.9):
        < 2.1.5-0744, < 3.1.2-1025, < 3.2.1-1259
      - CVE-2026-13660 (CVSS 9.6): < 3.2.0-1257
    """
    ver = (major, minor, micro, build)
    ver_str = raw_str or f"{major}.{minor}.{micro}-{build:04d}"
    sqli_cves = "CVE-2026-18919, CVE-2026-19214, CVE-2026-19215, CVE-2026-19216 (CVSS 9.9)"

    if (major, minor) < (2, 1) or (major == 2 and ver < (2, 1, 5, 744)):
        return True, (
            f"Synology CMS {ver_str} is prior to 2.1.5-0744 and 3.2.0-1257; affected by "
            f"{sqli_cves} and CVE-2026-13660 (CVSS 9.6)."
        )

    if major == 2 and ver >= (2, 1, 5, 744):
        return True, (
            f"Synology CMS {ver_str} is patched against {sqli_cves} (>= 2.1.5-0744), "
            f"but remains prior to 3.2.0-1257 (CVE-2026-13660, CVSS 9.6)."
        )

    if (major, minor) in ((3, 0), (3, 1)):
        if ver < (3, 1, 2, 1025):
            return True, (
                f"Synology CMS {ver_str} is prior to 3.1.2-1025 and 3.2.0-1257; affected by "
                f"{sqli_cves} and CVE-2026-13660 (CVSS 9.6)."
            )
        return True, (
            f"Synology CMS {ver_str} is patched against {sqli_cves} (>= 3.1.2-1025), "
            f"but remains prior to 3.2.0-1257 (CVE-2026-13660, CVSS 9.6)."
        )

    if (major, minor) == (3, 2):
        if ver < (3, 2, 0, 1257):
            return True, (
                f"Synology CMS {ver_str} is prior to 3.2.0-1257 / 3.2.1-1259; affected by "
                f"{sqli_cves} and CVE-2026-13660 (CVSS 9.6)."
            )
        if ver < (3, 2, 1, 1259):
            return True, (
                f"Synology CMS {ver_str} is prior to 3.2.1-1259 and is affected by {sqli_cves}."
            )
        return False, (
            f"Synology CMS {ver_str} is patched (>= 3.2.1-1259) against "
            f"CVE-2026-13660 and CVE-2026-18919/19214/19215/19216."
        )

    if ver >= (3, 2, 1, 1259):
        return False, (
            f"Synology CMS {ver_str} is patched (>= 3.2.1-1259) against "
            f"CVE-2026-13660 and CVE-2026-18919/19214/19215/19216."
        )

    return True, (
        f"Synology CMS {ver_str} is prior to 3.2.1-1259 and affected by "
        f"{sqli_cves} and CVE-2026-13660 (CVSS 9.6)."
    )


def is_synology_mailplus_version_vulnerable(
    major: int, minor: int, micro: int, build: int, raw_str: str = ""
) -> Tuple[bool, str]:
    """
    Evaluates whether a Synology MailPlus Server version is affected by:
      - CVE-2026-13136 (CVSS 10.0): < 4.0.1-21663 (2xxxx build train) and < 4.0.1-31663 (3xxxx build train)
      - CVE-2025-15660 (CVSS 9.6): < 4.0.0-21657 (2xxxx build train) and < 4.0.0-31657 (3xxxx build train)
    """
    ver = (major, minor, micro, build)
    ver_str = raw_str or f"{major}.{minor}.{micro}-{build}"
    is_3xxxx_train = build >= 30000

    prng_fix = (4, 0, 0, 31657) if is_3xxxx_train else (4, 0, 0, 21657)
    auth_fix = (4, 0, 1, 31663) if is_3xxxx_train else (4, 0, 1, 21663)
    fix_label = "4.0.1-31663" if is_3xxxx_train else "4.0.1-21663"
    prng_label = "4.0.0-31657" if is_3xxxx_train else "4.0.0-21657"

    if ver < prng_fix:
        return True, (
            f"Synology MailPlus Server {ver_str} is prior to {prng_label} and {fix_label}; "
            f"affected by CVE-2026-13136 (CVSS 10.0) and CVE-2025-15660 (CVSS 9.6)."
        )

    if ver < auth_fix:
        return True, (
            f"Synology MailPlus Server {ver_str} is prior to {fix_label} and is affected by "
            f"CVE-2026-13136 (CVSS 10.0, incorrect authorization in remote service)."
        )

    return False, (
        f"Synology MailPlus Server {ver_str} is patched (>= {fix_label}) against "
        f"CVE-2026-13136 and CVE-2025-15660."
    )


def is_synology_dsm_version_vulnerable(
    major: int, minor: int, micro: int, build: int, update_num: int
) -> Tuple[bool, str]:
    """
    Evaluates whether a Synology DSM release tuple is affected by CVE-2026-120382 (CVSS 9.8)
    and/or CVE-2026-76954 (CVSS 9.8).
      - < 7.1.1-42962-10: Vulnerable (CVE-2026-120382 & CVE-2026-76954)
      - 7.2.1 < 7.2.1-69057-14: Vulnerable (< 13: both; == 13: CVE-2026-120382)
      - 7.2.2 < 7.2.2-72806-11: Vulnerable (< 10: both; == 10: CVE-2026-120382)
      - 7.3.x < 7.3.2-86009-6: Vulnerable (< 5: both; == 5: CVE-2026-120382)
      - 7.4.x < 7.4.1-90080-2: Vulnerable (< 1: both; == 1: CVE-2026-120382)
    """
    ver_str = f"{major}.{minor}.{micro}-{build}-{update_num}"

    if (major, minor, micro) < (7, 1, 1):
        return True, (
            f"Synology DSM {ver_str} is earlier than the minimum patched branch 7.1.1-42962-10 "
            f"and is affected by CVE-2026-120382 and CVE-2026-76954."
        )

    if (major, minor, micro) == (7, 1, 1):
        if (build, update_num) < (42962, 10):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.1.1-42962-10 and is affected by "
                f"CVE-2026-120382 and CVE-2026-76954."
            )
        return False, f"Synology DSM {ver_str} is patched (>= 7.1.1-42962-10) against CVE-2026-120382."

    if (7, 1, 1) < (major, minor, micro) < (7, 2, 1):
        return True, (
            f"Synology DSM {ver_str} is earlier than the minimum patched branch 7.2.1-69057-14 "
            f"and is affected by CVE-2026-120382 and CVE-2026-76954."
        )

    if (major, minor, micro) == (7, 2, 1):
        if (build, update_num) < (69057, 13):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.2.1-69057-14 and is affected by "
                f"CVE-2026-120382 and CVE-2026-76954."
            )
        if (build, update_num) < (69057, 14):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.2.1-69057-14 and is affected by CVE-2026-120382."
            )
        return False, (
            f"Synology DSM {ver_str} is patched (>= 7.2.1-69057-14) against "
            f"CVE-2026-120382 and CVE-2026-76954."
        )

    if (major, minor, micro) == (7, 2, 2):
        if (build, update_num) < (72806, 10):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.2.2-72806-11 and is affected by "
                f"CVE-2026-120382 and CVE-2026-76954."
            )
        if (build, update_num) < (72806, 11):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.2.2-72806-11 and is affected by CVE-2026-120382."
            )
        return False, (
            f"Synology DSM {ver_str} is patched (>= 7.2.2-72806-11) against "
            f"CVE-2026-120382 and CVE-2026-76954."
        )

    if (major, minor) == (7, 3):
        if (micro, build, update_num) < (2, 86009, 5):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.3.2-86009-6 and is affected by "
                f"CVE-2026-120382 and CVE-2026-76954."
            )
        if (micro, build, update_num) < (2, 86009, 6):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.3.2-86009-6 and is affected by CVE-2026-120382."
            )
        return False, (
            f"Synology DSM {ver_str} is patched (>= 7.3.2-86009-6) against "
            f"CVE-2026-120382 and CVE-2026-76954."
        )

    if (major, minor) == (7, 4):
        if (micro, build, update_num) < (1, 90080, 1):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.4.1-90080-2 and is affected by "
                f"CVE-2026-120382 and CVE-2026-76954."
            )
        if (micro, build, update_num) < (1, 90080, 2):
            return True, (
                f"Synology DSM {ver_str} is prior to 7.4.1-90080-2 and is affected by CVE-2026-120382."
            )
        return False, (
            f"Synology DSM {ver_str} is patched (>= 7.4.1-90080-2) against "
            f"CVE-2026-120382 and CVE-2026-76954."
        )

    return False, (
        f"Synology DSM {ver_str} is outside the affected branches for "
        f"CVE-2026-120382 and CVE-2026-76954."
    )


class SynologyDSMAuditPlugin(BasePlugin):
    """
    RTMS Security Plugin: Synology DiskStation Manager (DSM), Central Management System (CMS),
    and MailPlus Server Multi-CVE Compliance Audit
    (CVE-2026-13136, CVE-2025-15660, CVE-2026-13660, CVE-2026-18919, CVE-2026-19214,
     CVE-2026-19215, CVE-2026-19216, CVE-2026-120382, CVE-2026-76954).
    """

    def __init__(self):
        super().__init__()
        self.info = {
            "name": (
                "Synology DSM, CMS & MailPlus Server Multi-CVE Compliance Audit "
                "(CVE-2026-13136 / CVE-2026-18919 / CVE-2026-120382 / CVE-2026-76954)"
            ),
            "description": (
                "Passive version compliance check for Synology DiskStation Manager (DSM), "
                "Central Management System (CMS), and MailPlus Server against 9 critical CVEs "
                "(CVSS 9.6–10.0)."
            ),
            "severity": "CRITICAL",
            "cve": (
                "CVE-2026-13136, CVE-2025-15660, CVE-2026-13660, CVE-2026-18919, "
                "CVE-2026-19214, CVE-2026-19215, CVE-2026-19216, CVE-2026-120382, CVE-2026-76954"
            ),
            "version": "1.2.0",
        }
        self.target_ports = DEFAULT_DSM_PORTS.copy()
        self.ssl_ports = sorted(list(SSL_PORTS))
        self.discovered_ports: List[int] = []

    def check_requirements(self, target_ip: str, target_services: Any) -> bool:
        self.discovered_ports = []

        if isinstance(target_services, dict):
            for port_raw, s_info in target_services.items():
                try:
                    port = int(port_raw)
                except (ValueError, TypeError):
                    continue

                s_name = ""
                if isinstance(s_info, dict):
                    s_name = str(s_info.get("name") or s_info.get("service") or "").lower()
                elif isinstance(s_info, str):
                    s_name = s_info.lower()

                if (
                    port in self.target_ports
                    or "http" in s_name
                    or "synology" in s_name
                    or "dsm" in s_name
                    or "upnp" in s_name
                ):
                    self.discovered_ports.append(port)

        elif isinstance(target_services, (list, set, tuple)):
            for p in target_services:
                try:
                    port = int(p)
                    if port in self.target_ports or port in (80, 443, 5000, 5001, 8080, 8443):
                        self.discovered_ports.append(port)
                except (ValueError, TypeError):
                    continue

        self.discovered_ports = sorted(list(set(self.discovered_ports)))
        return len(self.discovered_ports) > 0

    def probe_http_endpoint(
        self,
        target_ip: str,
        port: int,
        path: str = "/webman/index.cgi",
        timeout: float = 4.0,
    ) -> Optional[Dict[str, Any]]:
        use_ssl = port in SSL_PORTS
        conn = None

        try:
            if use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(target_ip, port=port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(target_ip, port=port, timeout=timeout)

            headers = {
                "User-Agent": "RTMS-Security-Audit/1.2 (Plugin CVE-2026-13136)",
                "Accept": "text/html,application/json,*/*",
                "Connection": "close",
            }

            conn.request("GET", path, headers=headers)
            response = conn.getresponse()
            raw_body = response.read(16384).decode("utf-8", errors="replace")

            resp_headers: Dict[str, str] = {}
            for k, v in response.getheaders():
                resp_headers[k.lower()] = v

            return {
                "port": port,
                "path": path,
                "status_code": response.status,
                "headers": resp_headers,
                "body_snippet": raw_body[:8192],
            }
        except (socket.timeout, ConnectionRefusedError):
            return None
        except Exception as e:
            logger.debug(f"HTTP probe failed on {target_ip}:{port}{path}: {e}")
            return None
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def inspect_target_port(self, target_ip: str, port: int, timeout: float = 4.0) -> Optional[Dict[str, Any]]:
        candidate_paths = [
            ("/webman/index.cgi", "Synology DSM /webman/index.cgi desktop portal"),
            (
                "/webapi/entry.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.Core.System,SYNO.CMS.Server,SYNO.MailServer.Config",
                "Synology DSM SYNO.API.Info metadata endpoint",
            ),
            ("/mail/", "Synology MailPlus web portal"),
            ("/", "Synology DSM HTTP root"),
        ]

        dsm_detected = False
        detected_source = ""

        for path, source_label in candidate_paths:
            probe = self.probe_http_endpoint(target_ip, port, path=path, timeout=timeout)
            if not probe:
                continue

            headers = probe.get("headers", {})
            body = probe.get("body_snippet", "")
            combined = f"{headers}\n{body}"
            combined_lower = combined.lower()

            if (
                "synology" in combined_lower
                or "diskstation" in combined_lower
                or "syno.api.auth" in combined_lower
                or "webman/index.cgi" in combined_lower
                or "syno_SDS" in combined
                or "mailplus" in combined_lower
            ):
                dsm_detected = True
                detected_source = source_label

                if "mailplus" in combined_lower:
                    mp_ver = parse_synology_package_version(combined)
                    if mp_ver and mp_ver[0] <= 4 and mp_ver[3] >= 20000:
                        major, minor, micro, build, ver_str = mp_ver
                        is_vuln, reason = is_synology_mailplus_version_vulnerable(major, minor, micro, build, ver_str)
                        return {
                            "port": port,
                            "service_detected": True,
                            "component": "Synology MailPlus Server",
                            "version": ver_str,
                            "source": detected_source,
                            "is_vulnerable": is_vuln,
                            "reason": reason,
                        }

                ver_info = parse_synology_dsm_version(combined)
                if ver_info:
                    major, minor, micro, build, upd, ver_str = ver_info
                    is_vuln, reason = is_synology_dsm_version_vulnerable(major, minor, micro, build, upd)
                    return {
                        "port": port,
                        "service_detected": True,
                        "component": "Synology DSM",
                        "version": ver_str,
                        "source": detected_source,
                        "is_vulnerable": is_vuln,
                        "reason": reason,
                    }

        if dsm_detected:
            return {
                "port": port,
                "service_detected": True,
                "component": "Synology DSM",
                "version": "Concealed",
                "source": detected_source,
                "is_vulnerable": False,
                "concealed": True,
                "reason": (
                    "Synology DSM web interface or API is active, but the exact build/update version "
                    "is concealed in unauthenticated responses. Verify DSM >= 7.1.1-42962-10 / 7.2.1-69057-14 / "
                    "7.2.2-72806-11 / 7.3.2-86009-6 / 7.4.1-90080-2, CMS >= 3.2.1-1259, and "
                    "MailPlus Server >= 4.0.1-21663 / 4.0.1-31663."
                ),
            }

        return None

    def evaluate_supplied_version(self, version_str: str, component: str = "auto") -> Dict[str, Any]:
        """Evaluate a manually supplied DSM, CMS, or MailPlus Server version string."""
        raw = version_str.strip()
        comp = component.lower().strip()

        if raw.lower().startswith("cms:"):
            comp = "cms"
            raw = raw[4:].strip()
        elif raw.lower().startswith("mailplus:"):
            comp = "mailplus"
            raw = raw[9:].strip()
        elif raw.lower().startswith("dsm:"):
            comp = "dsm"
            raw = raw[4:].strip()

        if comp == "cms":
            parsed = parse_synology_package_version(raw)
            if not parsed:
                return self.format_result("Inconclusive", proof=version_str, details=f"Unrecognized Synology CMS version format: '{version_str}'.")
            is_vuln, reason = is_synology_cms_version_vulnerable(*parsed)
            return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology CMS {parsed[4]} (supplied version)", details=reason)

        if comp == "mailplus":
            parsed = parse_synology_package_version(raw)
            if not parsed:
                return self.format_result("Inconclusive", proof=version_str, details=f"Unrecognized Synology MailPlus Server version format: '{version_str}'.")
            is_vuln, reason = is_synology_mailplus_version_vulnerable(*parsed)
            return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology MailPlus Server {parsed[4]} (supplied version)", details=reason)

        if comp == "dsm":
            parsed_dsm = parse_synology_dsm_version(raw)
            if not parsed_dsm:
                return self.format_result("Inconclusive", proof=version_str, details=f"Unrecognized Synology DSM version format: '{version_str}'.")
            major, minor, micro, build, upd, ver_str = parsed_dsm
            is_vuln, reason = is_synology_dsm_version_vulnerable(major, minor, micro, build, upd)
            return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology DSM {ver_str} (supplied version)", details=reason)

        # Auto-detect component from version pattern
        parsed_dsm = parse_synology_dsm_version(raw)
        if parsed_dsm:
            major, minor, micro, build, upd, ver_str = parsed_dsm
            is_vuln, reason = is_synology_dsm_version_vulnerable(major, minor, micro, build, upd)
            return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology DSM {ver_str} (supplied version)", details=reason)

        parsed_pkg = parse_synology_package_version(raw)
        if parsed_pkg:
            major, minor, micro, build, ver_str = parsed_pkg
            if major >= 4 or build >= 20000:
                is_vuln, reason = is_synology_mailplus_version_vulnerable(major, minor, micro, build, ver_str)
                return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology MailPlus Server {ver_str} (supplied version)", details=reason)
            is_vuln, reason = is_synology_cms_version_vulnerable(major, minor, micro, build, ver_str)
            return self.format_result("Vulnerable" if is_vuln else "OK", proof=f"Synology CMS {ver_str} (supplied version)", details=reason)

        return self.format_result("Inconclusive", proof=version_str, details=f"Unrecognized Synology version format: '{version_str}'.")

    def run_audit(self, target_ip: str, target_services: Any, credentials: Any = None) -> Dict[str, Any]:
        ports_to_scan = self.discovered_ports if self.discovered_ports else self.target_ports
        vulnerable_findings: List[str] = []
        safe_findings: List[str] = []
        concealed_findings: List[str] = []

        for port in ports_to_scan:
            result = self.inspect_target_port(target_ip, port)
            if not result or not result.get("service_detected"):
                continue

            port_label = f"Port {port}"
            comp = result.get("component", "Synology DSM")
            if result.get("is_vulnerable"):
                vulnerable_findings.append(
                    f"- [{port_label}] {comp} {result.get('version')} detected via {result.get('source')}. "
                    f"Result: {result.get('reason')}"
                )
            elif result.get("concealed"):
                concealed_findings.append(
                    f"- [{port_label}] {result.get('reason')} (Source: {result.get('source')})"
                )
            else:
                safe_findings.append(
                    f"- [{port_label}] {comp} {result.get('version')} detected via {result.get('source')}. "
                    f"Result: {result.get('reason')}"
                )

        if vulnerable_findings:
            proof = (
                f"CVE-2026-13136 / CVE-2026-18919 / CVE-2026-120382 / CVE-2026-76954 affected Synology service detected on {target_ip}.\n"
                + "\n".join(vulnerable_findings)
            )
            details = (
                f"CRITICAL COMPLIANCE FINDING (Synology DSM / CMS / MailPlus Server - CVSS 9.6–10.0):\n"
                f"The target host {target_ip} runs an affected Synology release.\n\n"
                f"Advisory Summary:\n"
                f"- CVE-2026-13136 (CVSS 10.0): Incorrect authorization in Synology MailPlus Server (< 4.0.1-21663 / < 4.0.1-31663).\n"
                f"- CVE-2025-15660 (CVSS 9.6): Weak PRNG in MailPlus Server Redis component (< 4.0.0-21657 / < 4.0.0-31657).\n"
                f"- CVE-2026-18919, CVE-2026-19214, CVE-2026-19215, CVE-2026-19216 (CVSS 9.9): SQL injection in DSM Central Management System (< 2.1.5-0744 / < 3.1.2-1025 / < 3.2.1-1259).\n"
                f"- CVE-2026-13660 (CVSS 9.6): Missing authorization in DSM Central Management System (< 3.2.0-1257).\n"
                f"- CVE-2026-120382 (CVSS 9.8): Improper neutralization of argument delimiters in DSM OAuth API.\n"
                f"- CVE-2026-76954 (CVSS 9.8): SQL injection in DSM Auth API.\n\n"
                f"Affected Endpoints:\n" + "\n".join(vulnerable_findings) + "\n\n"
                f"Remediation:\n"
                f"1. Update Synology DSM to 7.1.1-42962-10+, 7.2.1-69057-14+, 7.2.2-72806-11+, 7.3.2-86009-6+, or 7.4.1-90080-2+.\n"
                f"2. Update Synology Central Management System to 3.2.1-1259+ (and MailPlus Server to 4.0.1-21663+ / 4.0.1-31663+).\n"
                f"3. Restrict external access to DSM management ports (5000/TCP and 5001/TCP) via firewall rules."
            )
            return self.format_result("Vulnerable", proof=proof, details=details)

        if concealed_findings and not safe_findings:
            proof = "Synology DSM service detected (exact build/update version concealed)."
            details = (
                f"Synology DSM service detected on {target_ip}; manual build verification required:\n"
                + "\n".join(concealed_findings)
            )
            return self.format_result("Warning", proof=proof, details=details)

        if safe_findings:
            proof = f"Audited ports: {ports_to_scan}\n" + "\n".join(safe_findings)
            details = (
                f"Safe: Synology instance on {target_ip} meets the minimum patched release:\n"
                + "\n".join(safe_findings)
            )
            return self.format_result("OK", proof=proof, details=details)

        return self.format_result(
            "OK",
            proof=f"Audited ports: {ports_to_scan}",
            details="No affected Synology DSM services detected on target ports.",
        )


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description=(
            "Passive version compliance check for Synology DSM, Central Management System (CMS), "
            "and MailPlus Server (CVE-2026-13136, CVE-2026-18919..19216, CVE-2026-13660, CVE-2026-76954)."
        )
    )
    parser.add_argument("target_pos", nargs="?", help="Target hostname or IP address")
    parser.add_argument("--target", dest="target_opt", help="Target hostname or IP address")
    parser.add_argument(
        "--version",
        dest="override_version",
        help="Override detected version string (auto-detects DSM, CMS, or MailPlus; supports prefixes dsm:, cms:, mailplus:)",
    )
    parser.add_argument("--cms-version", dest="cms_version", help="Explicit Synology CMS package version (e.g. 3.2.0-1256)")
    parser.add_argument(
        "--mailplus-version",
        dest="mailplus_version",
        help="Explicit Synology MailPlus Server version (e.g. 4.0.0-21656)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        nargs="+",
        type=int,
        default=DEFAULT_DSM_PORTS,
        help="Ports to inspect (default: 5000 5001 443 80)",
    )
    parser.add_argument("--timeout", type=float, default=4.0, help="Connection timeout in seconds (default: 4.0)")

    args = parser.parse_args()
    target = args.target_opt or args.target_pos
    if not target:
        parser.error("A target hostname or IP address is required (positional or --target).")

    plugin = SynologyDSMAuditPlugin()
    if args.cms_version:
        print(plugin.evaluate_supplied_version(args.cms_version, component="cms"))
        sys.exit(0)
    if args.mailplus_version:
        print(plugin.evaluate_supplied_version(args.mailplus_version, component="mailplus"))
        sys.exit(0)
    if args.override_version:
        print(plugin.evaluate_supplied_version(args.override_version, component="auto"))
        sys.exit(0)

    if not plugin.check_requirements(target, args.ports):
        print(f"[-] No target ports selected among: {args.ports}")
        sys.exit(0)

    res = plugin.run_audit(target, args.ports)
    status = res.get("status", "Unknown")

    if status == "Vulnerable":
        print(f"[VULNERABLE] {target} runs a Synology build affected by critical CVEs.\n")
        print(res.get("details", ""))
        sys.exit(1)
    elif status == "Warning":
        print(f"[WARNING] {target} exposes Synology DSM services requiring build verification.\n")
        print(res.get("details", ""))
        sys.exit(0)
    else:
        print(f"[OK] {target}: {res.get('details', '')}")
        sys.exit(0)
