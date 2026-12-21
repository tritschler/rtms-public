#!/usr/bin/env python3
"""
RTMS Audit Plugin — Quantum CatDV Server Account Creation Restriction Audit
Target CVE:
  - CVE-2026-156441 (CVSS v3.1: 9.1, Critical): Quantum CatDV Server (formerly Square Box
    CatDV) before 10.8.1 does not properly restrict creation of user accounts, allowing
    unauthorized remote account provisioning (actively exploited in the wild in Dec 2026).

Affected & Patched Versions:
  - Quantum CatDV Server < 10.8.1 (Fixed in 10.8.1)

Strictly read-only passive version compliance check via supplied version (`--version`),
local server/inventory inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
inspection of `/`, `/catdv/`, `/catdv/api/1/info`, `/api/1/info`, and `/catdv/login`.
Does NOT submit account creation requests, login attempts, or state-changing API calls.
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


TARGET_CVE = "CVE-2026-156441"
CVSS_SCORE = 9.1
FIXED_VERSION = "10.8.1"
FIXED_TUPLE = (10, 8, 1)
DEFAULT_PORTS = (80, 443, 8080, 8443)


def _parse_ver_triple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_catdv_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Quantum CatDV Server version string into (major, minor, patch).
    Examples:
      - '10.8.0' -> (10, 8, 0)
      - 'Quantum CatDV Server 10.8.0' -> (10, 8, 0)
      - 'Square Box CatDV Server v10.7.3' -> (10, 7, 3)
      - '{"serverVersion": "10.8.1"}' -> (10, 8, 1)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for k in ("catdv_version", "serverVersion", "catdvVersion", "version"):
                val = str(data.get(k, "")).strip()
                if val:
                    vt = _parse_ver_triple(val)
                    if vt:
                        return vt
    except Exception:
        pass

    patterns = [
        r"(?:quantum\s+|square\s*box\s+)?catdv(?:\s+server)?\s*(?:version|ver|release|:|-|\s)\s*v?(\d+\.\d+(?:\.\d+)?)",
        r"[\"'](?:catdv_version|serverVersion|catdvVersion|version)[\"']\s*[:=]\s*[\"']v?(\d+\.\d+(?:\.\d+)?)[\"']",
        r"^\s*v?(\d+\.\d+\.\d+)(?:[-_+][0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            vt = _parse_ver_triple(m.group(1))
            if vt:
                return vt

    return None


def evaluate_catdv_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Quantum CatDV Server version tuple against CVE-2026-156441.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    if ver < FIXED_TUPLE:
        return (
            True,
            FIXED_VERSION,
            (
                f"Quantum CatDV Server {disp} (< {FIXED_VERSION}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}), an improper user account creation restriction flaw "
                f"reported as actively exploited in December 2026; fixed in {FIXED_VERSION}."
            ),
        )
    return (
        False,
        FIXED_VERSION,
        f"Quantum CatDV Server {disp} is patched (>= {FIXED_VERSION}) against {TARGET_CVE}.",
    )


class QuantumCatdvAuditPlugin(BasePlugin):
    name = "quantum_catdv_cve_2026_156441_audit"
    description = (
        "Passive version compliance check for Quantum CatDV Server (Square Box CatDV) "
        "improper user account creation restriction (CVE-2026-156441, CVSS 9.1)"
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
            "cve": TARGET_CVE,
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
            return bool(ports & set(DEFAULT_PORTS)) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in DEFAULT_PORTS:
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("catdv", "quantum", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[Tuple[int, int, int]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "version.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "catdv.properties",
            "server.properties",
            "sbom.json",
            "version.txt",
            "Dockerfile",
            "docker-compose.yml",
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

            parsed = parse_catdv_version(content)
            if parsed:
                evidence.append(
                    f"Extracted CatDV Server version from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
                )
                return parsed, evidence

        return None, evidence

    def _build_base_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}"]
        return [f"https://{host}", f"http://{host}:8080", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        catdv_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/catdv/", "/catdv/api/1/info", "/api/1/info", "/catdv/login"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json, text/html, */*",
                    },
                )
                body = ""
                headers: Dict[str, str] = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                if server_hdr:
                    evidence.append(f"{url} Server: {server_hdr}")

                combined = f"{server_hdr}\n{body}"
                if any(tok in combined.lower() for tok in ("catdv", "square box", "squarebox")):
                    catdv_detected = True

                if "catdv" in combined.lower() or "serverversion" in combined.lower():
                    parsed = parse_catdv_version(combined)
                    if parsed:
                        evidence.append(f"Extracted CatDV Server version from {url}")
                        return parsed, True, True, evidence

        return None, service_responsive, catdv_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("catdv_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        catdv_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_catdv_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, catdv_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "Quantum CatDV web interface detected, but exact Server version was not exposed passively."
                if catdv_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no Quantum CatDV Server metadata observed."
                    if service_responsive
                    else "Could not passively determine Quantum CatDV Server version."
                )
            )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if catdv_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify Quantum CatDV Server version and upgrade from < {FIXED_VERSION} to {FIXED_VERSION} or later."
                ),
                "evidence": evidence,
            }

        major, minor, patch = parsed
        vuln, fixed, reason = evaluate_catdv_version(major, minor, patch)
        ver_display = f"{major}.{minor}.{patch}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Quantum CatDV Server immediately to {fixed} or later, audit existing "
                    f"user and administrator accounts for unauthorized additions, and restrict management access."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": TARGET_CVE,
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Quantum CatDV Server Compliance Audit (CVE-2026-156441)"
    )
    parser.add_argument("--target", required=True, help="Target CatDV URL, hostname/IP, or local install directory")
    parser.add_argument("--version", dest="catdv_version", help="Override detected CatDV Server version (e.g. 10.8.0)")
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (e.g. 8080)")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with server manifests")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.catdv_version:
        opts["catdv_version"] = args.catdv_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(QuantumCatdvAuditPlugin(args.target, opts).run_audit())
