#!/usr/bin/env python3
"""
RTMS Audit Plugin — Tenable Security Center & Nessus Multi-CVE Critical Compliance Audit
Target CVEs (4 Critical CVEs, CVSS v3.1: 9.1–9.9):
  - Tenable Security Center (< 6.10.0, fixed in 6.10.0+):
      * CVE-2026-131888 (CVSS v3.1: 9.9, Critical): SQL injection in a vulnerability
        analysis filter running with elevated database privileges.
      * CVE-2026-131889 (CVSS v3.1: 9.1, Critical): OS command injection in background
        job handling of uploaded request data.
      * CVE-2026-131897 (CVSS v3.1: 9.1, Critical): OS command injection in archive
        file import handling.
  - Tenable Nessus (< 10.12.5, fixed in 10.12.5+):
      * CVE-2026-103947 (CVSS v3.1: 9.1, Critical): Insufficient integrity verification
        of plugin archives obtained through the plugin update channel.

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment manifest scan (`--project-dir`), or non-intrusive unauthenticated GET
requests to standard public metadata endpoints (`/rest/system` for Security Center on
port 443; `/server/properties` and `/server/status` for Nessus on port 8834).
Does NOT authenticate, submit SQL/command payloads, upload archives, or modify plugins.
"""

import argparse
import json
import os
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


SECURITY_CENTER_CVES: List[str] = [
    "CVE-2026-131888",
    "CVE-2026-131889",
    "CVE-2026-131897",
]
NESSUS_CVES: List[str] = ["CVE-2026-103947"]
TENABLE_ALL_CVES: List[str] = SECURITY_CENTER_CVES + NESSUS_CVES

SC_FIXED_VERSION = (6, 10, 0)
SC_FIXED_STR = "6.10.0"

NESSUS_FIXED_VERSION = (10, 12, 5)
NESSUS_FIXED_STR = "10.12.5"


def _normalize_product(product: Optional[str]) -> str:
    if not product:
        return ""
    low = product.strip().lower()
    if low in ("sc", "tenable.sc", "tenable_sc", "security_center", "securitycenter", "security-center"):
        return "security_center"
    if low in ("nessus", "nessus_pro", "nessus_manager", "tenable_nessus"):
        return "nessus"
    return ""


def parse_tenable_version(
    text: str, product_hint: str = ""
) -> Optional[Tuple[int, int, int, str]]:
    """
    Parse a Tenable Security Center or Nessus version string into
    (major, minor, patch, product) where product is 'security_center' or 'nessus'.
    Examples:
      - '6.9.0' -> (6, 9, 0, 'security_center')
      - 'Tenable Security Center 6.10.0' -> (6, 10, 0, 'security_center')
      - 'Tenable.sc 6.7.1' -> (6, 7, 1, 'security_center')
      - '10.12.4' -> (10, 12, 4, 'nessus')
      - 'Nessus 10.12.5' -> (10, 12, 5, 'nessus')
      - 'FROM tenable/nessus:10.11.2-ubuntu' -> (10, 11, 2, 'nessus')
    """
    if not text:
        return None

    clean = text.strip()
    norm_hint = _normalize_product(product_hint)

    # Pattern 1: Explicit Security Center label
    m_sc = re.search(
        r"(?:Tenable\.sc|Tenable\s+Security\s+Center|Security[\s_-]*Center|tenable[_-]?sc)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_sc:
        return (int(m_sc.group(1)), int(m_sc.group(2)), int(m_sc.group(3)), "security_center")

    # Pattern 2: Explicit Nessus label
    m_nessus = re.search(
        r"(?:Tenable\s+Nessus|Nessus(?:Pro|Manager|Expert|Essentials)?|tenable/nessus)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_nessus:
        return (int(m_nessus.group(1)), int(m_nessus.group(2)), int(m_nessus.group(3)), "nessus")

    # Pattern 3: Standalone semver string (e.g., --version 6.9.0 or 10.12.4)
    m_raw = re.match(
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-._+][0-9a-zA-Z.-]+)?\s*$",
        clean,
        re.IGNORECASE,
    )
    if m_raw:
        major, minor, patch = int(m_raw.group(1)), int(m_raw.group(2)), int(m_raw.group(3))
        if norm_hint:
            prod = norm_hint
        else:
            prod = "security_center" if major <= 6 else "nessus"
        return (major, minor, patch, prod)

    return None


def evaluate_tenable_version(
    major: int, minor: int, patch: int, product: str
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate Tenable Security Center or Nessus version against the 4 critical CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    prod = _normalize_product(product) or ("security_center" if major <= 6 else "nessus")

    if prod == "security_center":
        if ver < SC_FIXED_VERSION:
            return (
                True,
                list(SECURITY_CENTER_CVES),
                9.9,
                SC_FIXED_STR,
                (
                    f"Tenable Security Center {disp} (< {SC_FIXED_STR}) is vulnerable to "
                    f"{', '.join(SECURITY_CENTER_CVES)} (max CVSS v3.1: 9.9)."
                ),
            )
        return (
            False,
            [],
            0.0,
            SC_FIXED_STR,
            (
                f"Tenable Security Center {disp} is patched (>= {SC_FIXED_STR}) against "
                "CVE-2026-131888, CVE-2026-131889, and CVE-2026-131897."
            ),
        )

    if ver < NESSUS_FIXED_VERSION:
        return (
            True,
            list(NESSUS_CVES),
            9.1,
            NESSUS_FIXED_STR,
            (
                f"Tenable Nessus {disp} (< {NESSUS_FIXED_STR}) is vulnerable to "
                f"{', '.join(NESSUS_CVES)} (CVSS v3.1: 9.1)."
            ),
        )
    return (
        False,
        [],
        0.0,
        NESSUS_FIXED_STR,
        f"Tenable Nessus {disp} is patched (>= {NESSUS_FIXED_STR}) against CVE-2026-103947.",
    )


class TenableScNessusAuditPlugin(BasePlugin):
    name = "tenable_sc_nessus_cve_2026_131888_audit"
    description = (
        "Passive version compliance check for Tenable Security Center (< 6.10.0) and "
        "Tenable Nessus (< 10.12.5) critical vulnerabilities "
        "(CVE-2026-131888, CVE-2026-131889, CVE-2026-131897, CVE-2026-103947; CVSS 9.9)"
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
            "cve": "CVE-2026-131888",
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
            return bool(ports & {443, 8834, 8443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (443, 8834, 8443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("tenable", "nessus", "securitycenter", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str, product_hint: str
    ) -> Tuple[Optional[Tuple[int, int, int, str]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "Dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
            "Chart.yaml",
            "values.yaml",
            "tenable.conf",
        )
        for fname in candidate_files:
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(65536)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            parsed = parse_tenable_version(content, product_hint=product_hint)
            if parsed:
                evidence.append(
                    f"Tenable ({parsed[3]}) version extracted from {fname}: "
                    f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                )
                return parsed, evidence

        return None, evidence

    def _http_get(
        self, url: str, timeout: int, ctx: ssl.SSLContext
    ) -> Tuple[Optional[int], Dict[str, str], str, Optional[str]]:
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "User-Agent": "RTMS-Compliance-Audit/1.0",
                "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(65536).decode("utf-8", errors="ignore")
                return resp.status, headers, body, None
        except urllib.error.HTTPError as e:
            headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            body = ""
            try:
                body = e.read(65536).decode("utf-8", errors="ignore")
            except Exception:
                pass
            return e.code, headers, body, None
        except Exception as e:
            return None, {}, "", str(e)

    def _build_base_endpoints(
        self, target: str, port: Optional[int], product_hint: str
    ) -> List[Tuple[str, str]]:
        """
        Return list of (base_url, product_mode) tuples to probe passively.
        """
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            if product_hint:
                return [(clean, product_hint)]
            if ":8834" in clean:
                return [(clean, "nessus")]
            return [(clean, "security_center"), (clean, "nessus")]

        host = clean.split("/", 1)[0]
        if ":" in host and not host.startswith("["):
            h_part, p_part = host.rsplit(":", 1)
            if p_part.isdigit():
                host = h_part
                port = int(p_part)

        if port is not None:
            base = f"https://{host}:{port}"
            if product_hint:
                return [(base, product_hint)]
            if port == 8834:
                return [(base, "nessus")]
            return [(base, "security_center"), (base, "nessus")]

        if product_hint == "security_center":
            return [(f"https://{host}:443", "security_center")]
        if product_hint == "nessus":
            return [(f"https://{host}:8834", "nessus")]

        return [
            (f"https://{host}:443", "security_center"),
            (f"https://{host}:8834", "nessus"),
        ]

    def _probe_remote(
        self, target: str, timeout: int, port: Optional[int], product_hint: str
    ) -> Tuple[Optional[Tuple[int, int, int, str]], bool, Optional[str], List[str], Dict[str, str]]:
        evidence: List[str] = []
        metadata: Dict[str, str] = {}
        service_responsive = False
        detected_product: Optional[str] = None

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        endpoints = self._build_base_endpoints(target, port, product_hint)
        for base_url, prod_mode in endpoints:
            if prod_mode == "security_center":
                sc_url = f"{base_url}/rest/system"
                status, headers, body, err = self._http_get(sc_url, timeout, ctx)
                if err:
                    evidence.append(f"Passive GET {sc_url} failed: {err}")
                else:
                    service_responsive = True
                    evidence.append(f"Passive GET {sc_url} -> HTTP {status}")
                    if body:
                        try:
                            data = json.loads(body)
                            resp_obj = data.get("response") if isinstance(data, dict) else None
                            if isinstance(resp_obj, dict):
                                ver_str = str(resp_obj.get("version") or "").strip()
                                if resp_obj.get("buildID"):
                                    metadata["build_id"] = str(resp_obj["buildID"])
                                if resp_obj.get("releaseID"):
                                    metadata["release_id"] = str(resp_obj["releaseID"])
                                if ver_str:
                                    parsed = parse_tenable_version(
                                        ver_str, product_hint="security_center"
                                    )
                                    if parsed:
                                        evidence.append(
                                            f"Tenable Security Center version from /rest/system: {ver_str}"
                                        )
                                        return parsed, True, "security_center", evidence, metadata
                                if any(
                                    k in resp_obj
                                    for k in ("buildID", "releaseID", "uuid", "banner")
                                ):
                                    detected_product = "security_center"
                        except ValueError:
                            pass

                # Fallback read-only check on web root for Security Center title/banner
                root_url = f"{base_url}/"
                status_r, headers_r, body_r, err_r = self._http_get(root_url, timeout, ctx)
                if not err_r:
                    service_responsive = True
                    if any(
                        tok in body_r.lower()
                        for tok in ("tenable.sc", "tenable security center", "securitycenter")
                    ):
                        detected_product = "security_center"
                        evidence.append(f"Tenable Security Center UI indicator observed at {root_url}")
                        parsed = parse_tenable_version(body_r, product_hint="security_center")
                        if parsed:
                            return parsed, True, "security_center", evidence, metadata

            elif prod_mode == "nessus":
                prop_url = f"{base_url}/server/properties"
                status, headers, body, err = self._http_get(prop_url, timeout, ctx)
                if err:
                    evidence.append(f"Passive GET {prop_url} failed: {err}")
                    continue

                service_responsive = True
                evidence.append(f"Passive GET {prop_url} -> HTTP {status}")
                server_hdr = headers.get("server", "")
                if server_hdr:
                    evidence.append(f"{prop_url} Server: {server_hdr}")
                    if "nessus" in server_hdr.lower():
                        detected_product = "nessus"

                if body:
                    try:
                        data = json.loads(body)
                        if isinstance(data, dict):
                            ver_str = str(data.get("server_version") or "").strip()
                            if data.get("nessus_type"):
                                metadata["nessus_type"] = str(data["nessus_type"])
                            if data.get("server_build"):
                                metadata["server_build"] = str(data["server_build"])
                            if data.get("nessus_ui_version"):
                                metadata["nessus_ui_version"] = str(data["nessus_ui_version"])
                            if ver_str:
                                parsed = parse_tenable_version(ver_str, product_hint="nessus")
                                if parsed:
                                    evidence.append(
                                        f"Tenable Nessus server_version from /server/properties: {ver_str}"
                                    )
                                    return parsed, True, "nessus", evidence, metadata
                            if any(k in data for k in ("nessus_type", "nessus_ui_version", "feed")):
                                detected_product = "nessus"
                    except ValueError:
                        pass

        return None, service_responsive, detected_product, evidence, metadata

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        product_hint = _normalize_product(self.options.get("product"))
        raw_version = self.options.get("tenable_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        metadata: Dict[str, str] = {}
        service_responsive = False
        detected_product: Optional[str] = product_hint or None
        parsed: Optional[Tuple[int, int, int, str]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_tenable_version(str(raw_version), product_hint=product_hint)
            if not parsed:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(TENABLE_ALL_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized Tenable version format: '{raw_version}'.",
                    "remediation": (
                        f"Verify installed version and upgrade Tenable Security Center to {SC_FIXED_STR}+ "
                        f"or Tenable Nessus to {NESSUS_FIXED_STR}+."
                    ),
                    "evidence": evidence,
                }
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir), product_hint)
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, detected_product, probe_ev, metadata = self._probe_remote(
                self.target, timeout, port, product_hint
            )
            evidence.extend(probe_ev)

        if not parsed:
            if detected_product == "security_center":
                finding = (
                    "Tenable Security Center detected, but exact version could not be read passively. "
                    "Verify installed version in Security Center UI/CLI and ensure >= 6.10.0."
                )
                cves = list(SECURITY_CENTER_CVES)
                sev = "MEDIUM"
            elif detected_product == "nessus":
                finding = (
                    "Tenable Nessus detected, but exact server_version could not be read passively. "
                    "Verify installed version (`nessusd -v`) and ensure >= 10.12.5."
                )
                cves = list(NESSUS_CVES)
                sev = "MEDIUM"
            else:
                finding = (
                    "Endpoint responsive, but neither Tenable Security Center nor Nessus version was disclosed."
                    if service_responsive
                    else "Could not passively determine Tenable Security Center or Nessus version."
                )
                cves = list(TENABLE_ALL_CVES)
                sev = "INFO"

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": cves,
                "severity": sev,
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade Tenable Security Center to {SC_FIXED_STR}+ and Tenable Nessus to {NESSUS_FIXED_STR}+."
                ),
                "evidence": evidence,
            }
            if detected_product:
                res["detected_product"] = detected_product
            if metadata:
                res["metadata"] = metadata
            return res

        major, minor, patch, prod = parsed
        vuln, matched_cves, max_cvss, fixed, reason = evaluate_tenable_version(
            major, minor, patch, prod
        )
        ver_display = f"{major}.{minor}.{patch}"
        prod_label = "Tenable Security Center" if prod == "security_center" else "Tenable Nessus"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "detected_product": prod,
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade {prod_label} immediately to version {fixed} or later. "
                    "Restrict management interface access to trusted administrative networks."
                ),
                "evidence": evidence,
            }
            if metadata:
                res["metadata"] = metadata
            return res

        res = {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "detected_product": prod,
            "cve": list(SECURITY_CENTER_CVES if prod == "security_center" else NESSUS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }
        if metadata:
            res["metadata"] = metadata
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Tenable Security Center & Nessus Multi-CVE Critical Compliance Audit "
            "(CVE-2026-131888 / 131889 / 131897 / 103947)"
        )
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname/IP, or local deployment directory"
    )
    parser.add_argument(
        "--version",
        dest="tenable_version",
        help="Override detected version string (e.g. '6.9.0' or 'Nessus 10.12.4')",
    )
    parser.add_argument(
        "--product",
        choices=["security_center", "nessus"],
        help="Optional explicit product selector (security_center or nessus)",
    )
    parser.add_argument("--port", type=int, help="Optional target HTTPS port (default: 443 SC / 8834 Nessus)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing Dockerfile or compose manifests",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.tenable_version:
        opts["tenable_version"] = args.tenable_version
    if args.product:
        opts["product"] = args.product
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(TenableScNessusAuditPlugin(args.target, opts).run_audit())
