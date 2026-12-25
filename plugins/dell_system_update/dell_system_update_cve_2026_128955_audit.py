#!/usr/bin/env python3
"""
RTMS Audit Plugin — Dell System Update Stack-Based Buffer Overflow Audit
Target CVE:
  - CVE-2026-128955 (CVSS v3.1: 9.8, Critical):
    Dell System Update, versions prior to 2.3.0.2, contains a stack-based buffer
    overflow vulnerability that could allow an unauthenticated remote attacker to
    execute arbitrary code.

Affected & Patched Versions:
  - Dell System Update < 2.3.0.2 -> Patched in 2.3.0.2

Strictly read-only passive version compliance check via supplied version (`--version`),
local Dell System Update installation/inventory inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/`, `/api/version`, `/dsu/version`, and
`/redfish/v1/` (default ports 443, 8443, 1311, 80, 8080).
Does NOT execute binaries, spawn subprocesses, or modify files.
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


TARGET_CVE = "CVE-2026-128955"
CVSS_SCORE = 9.8
DEFAULT_PORTS = (443, 8443, 1311, 80, 8080)
MIN_PATCHED_VERSION = (2, 3, 0, 2)


def parse_dsu_version(text: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Parse a Dell System Update version string into (major, minor, patch, build).
    Examples:
      - '2.3.0.1' -> (2, 3, 0, 1)
      - 'v2.3.0.2' -> (2, 3, 0, 2)
      - 'Dell System Update 2.2.0' -> (2, 2, 0, 0)
      - '{"dsu_version":"2.3.0.2"}' -> (2, 3, 0, 2)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("dsu_version", "dell_system_update_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                            int(m_json.group(4)) if m_json.group(4) is not None else 0,
                        )
    except Exception:
        pass

    patterns = [
        r'"(?:dsu_version|dell_system_update_version|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?"',
        r"(?:Dell\s+System\s+Update|dell-system-update|dsu)[^0-9\r\n]{1,30}v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?(?:[+\-][0-9A-Za-z._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)) if m.group(4) is not None else 0,
            )
    return None


def evaluate_dsu_version(
    major: int, minor: int, patch: int, build: int = 0
) -> Tuple[bool, str, str]:
    """
    Evaluate a Dell System Update version tuple against CVE-2026-128955.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch, build)
    disp = f"{major}.{minor}.{patch}.{build}"

    if ver < MIN_PATCHED_VERSION:
        return (
            True,
            "2.3.0.2",
            (
                f"Dell System Update {disp} (< 2.3.0.2) is vulnerable to CVE-2026-128955 "
                f"(CVSS v3.1: {CVSS_SCORE}, stack-based buffer overflow); "
                f"upgrade to 2.3.0.2 or later."
            ),
        )

    return (
        False,
        "2.3.0.2",
        f"Dell System Update {disp} is patched (>= 2.3.0.2) against CVE-2026-128955.",
    )


class DellSystemUpdateAuditPlugin(BasePlugin):
    name = "dell_system_update_cve_2026_128955_audit"
    description = (
        "Passive version compliance check for Dell System Update stack-based "
        "buffer overflow vulnerability (CVE-2026-128955, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Dell System Update Stack-Based Buffer Overflow Audit (CVE-2026-128955)",
            "description": "Passive version compliance check for Dell System Update stack-based buffer overflow vulnerability (CVE-2026-128955, CVSS 9.8)",
            "severity": "CRITICAL",
            "cve": "CVE-2026-128955",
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
                if any(tok in str(v).lower() for tok in ("dell", "dsu", "openmanage", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int, int]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "VERSION",
            "dsu.cfg",
            "dsu.conf",
            "invcol.xml",
            "inventory.xml",
            "inventory.json",
            "inventory.yml",
            "rpm_qa.txt",
            "dpkg_l.txt",
            "package_info.txt",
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

            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("dell system update", "dell-system-update", "dsu")
            ):
                continue

            parsed = parse_dsu_version(content)
            if parsed:
                evidence.append(
                    f"Dell System Update version extracted from {fname}: "
                    f"{parsed[0]}.{parsed[1]}.{parsed[2]}.{parsed[3]}"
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
                if (use_https is True or (use_https is None and port in (443, 8443, 1311)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:1311"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}"]
        return [f"https://{host}", f"https://{host}:1311", f"http://{host}:8080", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        dsu_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/api/version", "/dsu/version", "/redfish/v1/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/html,*/*",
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
                    for tok in ("dell system update", "dell-system-update", "dsu_version")
                ):
                    dsu_detected = True

                parsed = parse_dsu_version(body)
                if dsu_detected and parsed is not None:
                    evidence.append(f"Extracted Dell System Update version from passive GET {url}")
                    return parsed, True, True, evidence

        return None, service_responsive, dsu_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("dsu_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        dsu_detected = False
        parsed: Optional[Tuple[int, int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_dsu_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, dsu_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if dsu_detected:
                finding = (
                    "Dell System Update detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local inventory via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Dell System Update version metadata observed."
            else:
                finding = "Could not passively determine Dell System Update version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if dsu_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade Dell System Update to version 2.3.0.2 or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_dsu_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}.{parsed[3]}"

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
                "remediation": f"Upgrade Dell System Update immediately to {fixed} or later.",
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
        description="Dell System Update Stack-Based Buffer Overflow Compliance Audit (CVE-2026-128955)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target host/URL or local Dell System Update installation/inventory directory",
    )
    parser.add_argument(
        "--version",
        dest="dsu_version",
        help="Override detected Dell System Update version (e.g. 2.3.0.1)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 443/8443/1311/80/8080)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local installation or inventory directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.dsu_version:
        opts["dsu_version"] = args.dsu_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(DellSystemUpdateAuditPlugin(args.target, opts).run_audit())
