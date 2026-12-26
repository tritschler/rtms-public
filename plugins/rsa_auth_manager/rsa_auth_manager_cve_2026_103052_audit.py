#!/usr/bin/env python3
"""
RTMS Audit Plugin — RSA Authentication Manager CT-KIP RCE Compliance Audit
Target CVE:
  - CVE-2026-103052 (CVSS v3.1: 9.8, Critical):
    In RSA Authentication Manager before 8.9 P4, there is an unauthenticated remote
    code execution chain in the CT-KIP web service (ctkip-ws).

Affected & Patched Versions:
  - RSA Authentication Manager < 8.7 SP2 P8 -> Patched in 8.7 SP2 P8 (or 8.9 P4)
  - RSA Authentication Manager 8.8 < 8.8 P5 -> Patched in 8.8 P5
  - RSA Authentication Manager 8.9 < 8.9 P4 -> Patched in 8.9 P4

Strictly read-only passive version compliance check via supplied version (`--version`),
local RSA Authentication Manager manifest/version inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/`, `/console-ims/`, `/sc/`, `/ctkip-ws/`,
and `/api/version` (default ports 7004, 443, 7072, 8443, 80, 8080).
Does NOT send CT-KIP provisioning payloads, authenticate, or modify files.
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


TARGET_CVE = "CVE-2026-103052"
CVSS_SCORE = 9.8
DEFAULT_PORTS = (7004, 443, 7072, 8443, 80, 8080)


def parse_rsa_am_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse an RSA Authentication Manager version string into (major, minor, sp, patch).
    Examples:
      - '8.9 P3' -> (8, 9, 0, 3)
      - '8.9 P4' -> (8, 9, 0, 4)
      - '8.8 P4' -> (8, 8, 0, 4)
      - '8.7 SP2 P7' -> (8, 7, 2, 7)
      - '8.7.2.8' -> (8, 7, 2, 8)
      - '{"version": "8.9.0 P3"}' -> (8, 9, 0, 3)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("rsa_version", "auth_manager_version", "am_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    parsed = parse_rsa_am_version(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"(?:RSA\s+Authentication\s+Manager|Authentication\s+Manager|RSA\s+SecurID)[^0-9\r\n]{1,35}v?(\d+)\.(\d+)(?:\.\d+)?(?:\s*SP\s*(\d+))?(?:\s*P(?:atch)?\s*(\d+))?",
        r'"(?:rsa_version|auth_manager_version|am_version|version)"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\s*SP\s*(\d+))?(?:\s*P(?:atch)?\s*(\d+))?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)\.(\d+)\s*$",
        r"^\s*v?(\d+)\.(\d+)(?:\.\d+)?(?:\s*SP\s*(\d+))?(?:\s*P(?:atch)?\s*(\d+))?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if not m:
            continue
        if idx == 1:
            major = int(m.group(1))
            minor = int(m.group(2))
            sp = int(m.group(5)) if m.group(5) is not None else (int(m.group(3)) if m.group(3) is not None else 0)
            patch = int(m.group(6)) if m.group(6) is not None else (int(m.group(4)) if m.group(4) is not None else 0)
            return (major, minor, sp, patch)
        major = int(m.group(1))
        minor = int(m.group(2))
        sp = int(m.group(3)) if m.group(3) is not None else 0
        patch = int(m.group(4)) if m.group(4) is not None else 0
        return (major, minor, sp, patch)
    return None


def format_rsa_am_version(major: int, minor: int, sp: int, patch: int) -> str:
    parts = [f"{major}.{minor}"]
    if sp > 0:
        parts.append(f"SP{sp}")
    if patch > 0:
        parts.append(f"P{patch}")
    return " ".join(parts)


def evaluate_rsa_am_version(
    major: int, minor: int, sp: int = 0, patch: int = 0
) -> Tuple[bool, str, str]:
    """
    Evaluate an RSA Authentication Manager version tuple against CVE-2026-103052.
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_rsa_am_version(major, minor, sp, patch)

    if (major, minor) < (8, 7):
        return (
            True,
            "8.9 P4",
            (
                f"RSA Authentication Manager {disp} (< 8.7 SP2 P8) is vulnerable to CVE-2026-103052 "
                f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated CT-KIP RCE); upgrade to 8.9 P4 (or 8.7 SP2 P8 / 8.8 P5)."
            ),
        )

    if (major, minor) == (8, 7):
        if sp < 2 or (sp == 2 and patch < 8):
            return (
                True,
                "8.7 SP2 P8",
                (
                    f"RSA Authentication Manager {disp} (< 8.7 SP2 P8) is vulnerable to CVE-2026-103052 "
                    f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated CT-KIP RCE); apply 8.7 SP2 P8 or upgrade to 8.9 P4."
                ),
            )
        return (
            False,
            "8.7 SP2 P8",
            f"RSA Authentication Manager {disp} is patched (>= 8.7 SP2 P8) against CVE-2026-103052.",
        )

    if (major, minor) == (8, 8):
        if sp == 0 and patch < 5:
            return (
                True,
                "8.8 P5",
                (
                    f"RSA Authentication Manager {disp} (< 8.8 P5) is vulnerable to CVE-2026-103052 "
                    f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated CT-KIP RCE); apply 8.8 P5 or upgrade to 8.9 P4."
                ),
            )
        return (
            False,
            "8.8 P5",
            f"RSA Authentication Manager {disp} is patched (>= 8.8 P5) against CVE-2026-103052.",
        )

    if (major, minor) == (8, 9):
        if sp == 0 and patch < 4:
            return (
                True,
                "8.9 P4",
                (
                    f"RSA Authentication Manager {disp} (< 8.9 P4) is vulnerable to CVE-2026-103052 "
                    f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated CT-KIP RCE); apply 8.9 P4 or later."
                ),
            )
        return (
            False,
            "8.9 P4",
            f"RSA Authentication Manager {disp} is patched (>= 8.9 P4) against CVE-2026-103052.",
        )

    return (
        False,
        "8.9 P4",
        f"RSA Authentication Manager {disp} is patched (>= 8.9 P4) against CVE-2026-103052.",
    )


def _extract_rsa_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"ctkip[-_]?ws|ct-kip", content, re.IGNORECASE):
        indicators["ctkip_service_exposed"] = "true"
    if re.search(r"console-ims|security console|self-service console", content, re.IGNORECASE):
        indicators["rsa_console_detected"] = "true"
    return indicators


class RSAAuthManagerAuditPlugin(BasePlugin):
    name = "rsa_auth_manager_cve_2026_103052_audit"
    description = (
        "Passive version compliance check for RSA Authentication Manager CT-KIP web "
        "service unauthenticated RCE vulnerability (CVE-2026-103052, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "RSA Authentication Manager CT-KIP RCE Audit (CVE-2026-103052)",
            "description": "Passive version compliance check for RSA Authentication Manager CT-KIP web service unauthenticated RCE vulnerability (CVE-2026-103052, CVSS 9.8)",
            "severity": "CRITICAL",
            "cve": "CVE-2026-103052",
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
                if any(tok in str(v).lower() for tok in ("rsa", "securid", "ctkip", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int, int]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int, int]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "version.txt",
            "rsa_version.txt",
            "config.properties",
            "manifest.json",
            "inventory.json",
            "inventory.yml",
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

            indicators.update(_extract_rsa_indicators(content))

            if parsed_ver is None:
                parsed = parse_rsa_am_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"RSA Authentication Manager version extracted from {fname}: {format_rsa_am_version(*parsed)}"
                    )

        return parsed_ver, indicators, evidence

    def _build_base_urls(
        self, target: str, port: Optional[int], use_https: Optional[bool]
    ) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = (
                "http"
                if use_https is False or (use_https is None and port in (80, 8080))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}", f"http://{host}:8080"]
        return [
            f"https://{host}:7004",
            f"https://{host}",
            f"https://{host}:7072",
            f"https://{host}:8443",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        rsa_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/console-ims/", "/sc/", "/ctkip-ws/", "/api/version"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/html,application/xml,*/*",
                    },
                )
                body = ""
                resp_headers = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        resp_headers = str(getattr(resp, "headers", "")).lower()
                        body = resp.read(131072).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    resp_headers = str(getattr(e, "headers", "")).lower()
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                low = body.lower()
                if any(
                    tok in low or tok in resp_headers
                    for tok in ("rsa authentication manager", "rsa securid", "console-ims", "ctkip-ws")
                ):
                    rsa_detected = True

                indicators.update(_extract_rsa_indicators(body + "\n" + resp_headers))

                parsed = parse_rsa_am_version(body)
                if rsa_detected and parsed is not None:
                    evidence.append(f"Extracted RSA Authentication Manager version from passive GET {url}")
                    return parsed, True, True, indicators, evidence

        return None, service_responsive, rsa_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("rsa_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        rsa_detected = False
        parsed: Optional[Tuple[int, int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_rsa_am_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, rsa_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if rsa_detected:
                finding = (
                    "RSA Authentication Manager instance detected, but exact version/patch level was not passively disclosed. "
                    "Supply `--version` or inspect local inventory via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no RSA Authentication Manager version metadata observed."
            else:
                finding = "Could not passively determine RSA Authentication Manager version."

            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if rsa_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade RSA Authentication Manager to 8.9 P4, 8.8 P5, or 8.7 SP2 P8.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_rsa_am_version(*parsed)
        ver_display = format_rsa_am_version(*parsed)

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": [TARGET_CVE],
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Apply RSA Authentication Manager patch {fixed} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        res = {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": [TARGET_CVE],
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }
        if indicators:
            res["config_indicators"] = indicators
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="RSA Authentication Manager CT-KIP RCE Compliance Audit (CVE-2026-103052)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target RSA Authentication Manager URL, hostname/IP, or local manifest directory",
    )
    parser.add_argument(
        "--version",
        dest="rsa_version",
        help="Override detected version (e.g. '8.9 P3' or '8.7 SP2 P7')",
    )
    parser.add_argument(
        "--port",
        type=int,
        help="Optional HTTPS/HTTP port (default probes 7004/443/7072/8443)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local RSA Authentication Manager version/inventory directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.rsa_version:
        opts["rsa_version"] = args.rsa_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(RSAAuthManagerAuditPlugin(args.target, opts).run_audit())
