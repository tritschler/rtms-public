#!/usr/bin/env python3
"""
RTMS Audit Plugin — Sonatype Nexus Repository 3 Bearer Token Invalidation Audit
Target CVE:
  - CVE-2026-154392 (CVSS v4.0: 9.1, Critical): Sonatype Nexus Repository 3
    versions 3.0.0 before 3.99.0 do not properly invalidate format-specific
    bearer tokens when a local user account is deleted. If an account with the
    same user ID is created later, a previously issued token can authenticate
    as the new account and inherit its privileges.

Affected & Patched Versions:
  - Sonatype Nexus Repository 3: 3.0.0 through 3.98.x (< 3.99.0)
  - Patched in: 3.99.0 and later

Strictly read-only passive version compliance check via supplied version (`--version`),
local installation/manifest inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/`, `/service/rest/v1/status`, `/service/rest/v1/status/writable`,
and `/service/rest/swagger.json`.
Does NOT authenticate, create/delete user accounts, or replay bearer tokens.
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


TARGET_CVE = "CVE-2026-154392"
CVSS_SCORE = 9.1
MIN_AFFECTED_TUPLE = (3, 0, 0)
FIXED_VERSION = "3.99.0"
FIXED_TUPLE = (3, 99, 0)
DEFAULT_PORTS = (8081, 80, 443, 8443)


def parse_nexus_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Sonatype Nexus Repository 3 version string into (major, minor, patch).
    Examples:
      - '3.98.0' -> (3, 98, 0)
      - 'Nexus/3.95.0-02 (OSS)' -> (3, 95, 0)
      - '?_v=3.99.0-01' -> (3, 99, 0)
      - '{"version": "3.97.1"}' -> (3, 97, 1)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("nexus_version", "version", "app_version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(
                        r"\bv?(\d+)\.(\d+)(?:\.(\d+))?(?:[.\-][0-9A-Za-z]+)?\b", val
                    )
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3) or 0),
                        )
            info = data.get("info")
            if isinstance(info, dict) and "nexus" in str(info.get("title", "")).lower():
                val = str(info.get("version", "")).strip()
                m_sw = re.search(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?", val)
                if m_sw:
                    return (
                        int(m_sw.group(1)),
                        int(m_sw.group(2)),
                        int(m_sw.group(3) or 0),
                    )
    except Exception:
        pass

    patterns = [
        r"Nexus/(\d+)\.(\d+)(?:\.(\d+))?(?:[.\-][0-9A-Za-z]+)?",
        r"(?:Sonatype\s+Nexus(?:\s+Repository(?:\s+Manager)?)?|nexus-repository|nexus3)[^0-9\r\n]{1,30}v?(\d+)\.(\d+)(?:\.(\d+))?(?:[.\-][0-9A-Za-z]+)?",
        r"\?(?:_v|v|version)=v?(\d+)\.(\d+)(?:\.(\d+))?(?:[.\-][0-9A-Za-z]+)?",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[.\-][0-9A-Za-z]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def evaluate_nexus_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Nexus Repository 3 version tuple against CVE-2026-154392.
    Affected: 3.0.0 <= version < 3.99.0.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    if MIN_AFFECTED_TUPLE <= ver < FIXED_TUPLE:
        return (
            True,
            FIXED_VERSION,
            (
                f"Sonatype Nexus Repository {disp} (3.0.0 <= version < {FIXED_VERSION}) is vulnerable to "
                f"{TARGET_CVE} (CVSS v4.0: {CVSS_SCORE}, improper bearer token invalidation on local user deletion); "
                f"fixed in {FIXED_VERSION}."
            ),
        )
    return (
        False,
        FIXED_VERSION,
        (
            f"Sonatype Nexus Repository {disp} is not vulnerable to {TARGET_CVE} "
            f"(patched in >= {FIXED_VERSION} or outside 3.x branch)."
        ),
    )


class NexusRepositoryTokenInvalidationAuditPlugin(BasePlugin):
    name = "nexus_repository_token_invalidation_cve_2026_154392_audit"
    description = (
        "Passive version compliance check for Sonatype Nexus Repository 3 local user deletion "
        "bearer token invalidation flaw (CVE-2026-154392, CVSS 9.1)"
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
                if any(tok in s for tok in ("nexus", "http", "https", "jetty")):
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
            "docker-compose.yml",
            "docker-compose.yaml",
            "pom.xml",
            os.path.join("etc", "karaf", "system.properties"),
            os.path.join("bin", "nexus.vmoptions"),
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

            if "nexus" not in content.lower() and fname not in ("version.json",):
                continue

            parsed = parse_nexus_version(content)
            if parsed:
                evidence.append(
                    f"Nexus Repository version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}:8443", f"https://{host}"]
        if use_https is False:
            return [f"http://{host}:8081", f"http://{host}"]
        return [f"http://{host}:8081", f"https://{host}", f"http://{host}", f"https://{host}:8443"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        nexus_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/service/rest/v1/status", "/service/rest/v1/status/writable", "/service/rest/swagger.json"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/html,*/*",
                    },
                )
                headers: Dict[str, str] = {}
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(131072).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                nexus_hdr = headers.get("x-nexus-version", "")
                for hdr_val in (server_hdr, nexus_hdr):
                    if "nexus" in hdr_val.lower() or hdr_val == nexus_hdr and hdr_val:
                        nexus_detected = True
                        parsed_hdr = parse_nexus_version(hdr_val)
                        if parsed_hdr:
                            evidence.append(f"Extracted Nexus version from HTTP header at {url}")
                            return parsed_hdr, True, True, evidence

                combined = f"{server_hdr}\n{body}"
                if "nexus" in combined.lower() or "sonatype" in combined.lower():
                    nexus_detected = True
                    parsed_body = parse_nexus_version(body)
                    if parsed_body:
                        evidence.append(f"Extracted Nexus version from passive GET {url}")
                        return parsed_body, True, True, evidence

        return None, service_responsive, nexus_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("nexus_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        nexus_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_nexus_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, nexus_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if nexus_detected:
                finding = (
                    "Sonatype Nexus Repository 3 detected, but exact version was not passively disclosed. "
                    "Verify in System > Support > System Information or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Nexus Repository version metadata observed."
            else:
                finding = "Could not passively determine Sonatype Nexus Repository 3 version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if nexus_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify Sonatype Nexus Repository 3 version and upgrade to {FIXED_VERSION} or later. "
                    "Audit and revoke residual format-specific bearer tokens when deleting local accounts."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_nexus_version(*parsed)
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
                "remediation": (
                    f"Upgrade Sonatype Nexus Repository 3 immediately to version {fixed} or later. "
                    "Avoid reusing deleted local user IDs on unpatched instances and rotate format-specific bearer tokens."
                ),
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
        description="Sonatype Nexus Repository 3 Token Invalidation Compliance Audit (CVE-2026-154392)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Nexus Repository URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="nexus_version",
        help="Override detected Nexus Repository version (e.g. 3.98.0)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 8081/443/80)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Nexus installation or inventory directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.nexus_version:
        opts["nexus_version"] = args.nexus_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(NexusRepositoryTokenInvalidationAuditPlugin(args.target, opts).run_audit())
