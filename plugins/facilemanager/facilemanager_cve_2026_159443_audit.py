#!/usr/bin/env python3
"""
RTMS Audit Plugin — facileManager Client Registration SQL Injection Audit
Target CVE:
  - CVE-2026-159443 (CVSS v4.0: 10.0, Critical):
    facileManager before 6.0.11 contains a SQL injection vulnerability in
    admin-servers.php client registration via POST parameter names.

Affected & Patched Versions:
  - facileManager < 6.0.11 -> Patched in 6.0.11

Strictly read-only passive version compliance check via supplied version (`--version`),
local facileManager installation/configuration inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/`, `/index.php`, and `/login.php`
(default ports 443, 80, 8080, 8443).
Does NOT send POST requests, inject SQL payloads, or register clients.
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


TARGET_CVE = "CVE-2026-159443"
CVSS_SCORE = 10.0
DEFAULT_PORTS = (443, 80, 8080, 8443)
MIN_PATCHED_VERSION = (6, 0, 11)


def parse_facilemanager_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a facileManager version string into (major, minor, patch).
    Examples:
      - '6.0.10' -> (6, 0, 10)
      - 'v6.0.11' -> (6, 0, 11)
      - "$fm_version = '6.0.9';" -> (6, 0, 9)
      - 'facileManager v6.0.10' -> (6, 0, 10)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("facilemanager_version", "fm_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
    except Exception:
        pass

    patterns = [
        r"\$fm_version\s*=\s*['\"]v?(\d+)\.(\d+)\.(\d+)['\"]",
        r'"(?:facilemanager_version|fm_version|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"(?:facileManager|fm-modules/facileManager)[^0-9\r\n]{1,30}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[+\-][0-9A-Za-z._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_facilemanager_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a facileManager version tuple against CVE-2026-159443.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < MIN_PATCHED_VERSION:
        return (
            True,
            "6.0.11",
            (
                f"facileManager {disp} (< 6.0.11) is vulnerable to CVE-2026-159443 "
                f"(CVSS v4.0: {CVSS_SCORE}, unauthenticated SQL injection in "
                f"admin-servers.php client registration); upgrade to 6.0.11 or later."
            ),
        )

    return (
        False,
        "6.0.11",
        f"facileManager {disp} is patched (>= 6.0.11) against CVE-2026-159443.",
    )


class FacileManagerAuditPlugin(BasePlugin):
    name = "facilemanager_cve_2026_159443_audit"
    description = (
        "Passive version compliance check for facileManager client registration "
        "SQL injection vulnerability (CVE-2026-159443, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "facileManager Client Registration SQL Injection Audit (CVE-2026-159443)",
            "description": "Passive version compliance check for facileManager client registration SQL injection vulnerability (CVE-2026-159443, CVSS 10.0)",
            "severity": "CRITICAL",
            "cve": "CVE-2026-159443",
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
                if any(tok in str(v).lower() for tok in ("facilemanager", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "VERSION",
            os.path.join("fm-modules", "facileManager", "variables.inc.php"),
            "variables.inc.php",
            "config.inc.php",
            "docker-compose.yml",
            "docker-compose.yaml",
            "composer.json",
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

            if fname == "composer.json" and "facilemanager" not in content.lower():
                continue

            parsed = parse_facilemanager_version(content)
            if parsed:
                evidence.append(
                    f"facileManager version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
                )
                return parsed, evidence

        return None, evidence

    def _build_base_urls(
        self, target: str, port: Optional[int], use_https: Optional[bool]
    ) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = (
                "https"
                if (use_https is True or (use_https is None and port in (443, 8443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:8443"]
        if use_https is False:
            return [f"http://{host}", f"http://{host}:8080"]
        return [f"https://{host}", f"http://{host}", f"http://{host}:8080", f"https://{host}:8443"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        fm_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/index.php", "/login.php"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "text/html,application/json,*/*",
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
                if "facilemanager" in low or "facilemanager" in resp_headers:
                    fm_detected = True

                parsed = parse_facilemanager_version(body)
                if fm_detected and parsed is not None:
                    evidence.append(f"Extracted facileManager version from passive GET {url}")
                    return parsed, True, True, evidence

        return None, service_responsive, fm_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("facilemanager_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        fm_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_facilemanager_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, fm_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if fm_detected:
                finding = (
                    "facileManager instance detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local installation via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no facileManager version metadata observed."
            else:
                finding = "Could not passively determine facileManager version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if fm_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade facileManager immediately to 6.0.11 or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_facilemanager_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": [TARGET_CVE],
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade facileManager immediately to {fixed} or later.",
                "evidence": evidence,
            }

        return {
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="facileManager Client Registration SQL Injection Compliance Audit (CVE-2026-159443)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target facileManager URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="facilemanager_version",
        help="Override detected facileManager version (e.g. 6.0.10)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 443/80/8080/8443)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local facileManager installation directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.facilemanager_version:
        opts["facilemanager_version"] = args.facilemanager_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(FacileManagerAuditPlugin(args.target, opts).run_audit())
