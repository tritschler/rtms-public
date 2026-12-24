#!/usr/bin/env python3
"""
RTMS Audit Plugin — Milvus Management Config Alteration Missing Authentication Audit
Target CVE:
  - CVE-2026-158813 (CVSS v4.0: 9.3, Critical):
    Milvus 2.6.16 before 2.6.25 and 3.0.0 before 3.0.3 contains a missing
    authentication vulnerability in HandleAlterConfig() that allows unauthenticated
    attackers reaching management port 9091 to write arbitrary etcd configuration
    keys via /management/config/alter.

Affected & Patched Versions:
  - Milvus 2.6.16 - 2.6.24 -> Patched in 2.6.25 (with `common.security.managementMetricsOnly: true`)
  - Milvus 3.0.0 - 3.0.2   -> Patched in 3.0.3 (with `common.security.adminAuthEnabled: true`)

Strictly read-only passive version compliance check via supplied version (`--version`),
local Milvus installation/configuration inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/metrics`, `/healthz`, and `/api/v1/health`
(default management port 9091, plus 19530, 8080, 443, 80).
Does NOT modify configuration or invoke `/management/config/alter`.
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


TARGET_CVE = "CVE-2026-158813"
CVSS_SCORE = 9.3
DEFAULT_PORTS = (9091, 19530, 8080, 443, 80)


def parse_milvus_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Milvus version string into (major, minor, patch).
    Examples:
      - '2.6.20' -> (2, 6, 20)
      - 'v3.0.2' -> (3, 0, 2)
      - 'milvus_build_info{git_commit="abc",version="v2.6.24"} 1' -> (2, 6, 24)
      - 'milvusdb/milvus:v2.6.25' -> (2, 6, 25)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("milvus_version", "version"):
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
        r'milvus_build_info\{[^}]*version="v?(\d+)\.(\d+)\.(\d+)[^"]*"',
        r'"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"(?:milvusdb/milvus|milvus)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_milvus_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Milvus version tuple against CVE-2026-158813.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < (2, 6, 16):
        return (
            False,
            "2.6.25",
            f"Milvus {disp} is below 2.6.16 and is not affected by {TARGET_CVE}.",
        )

    if (2, 6, 16) <= ver < (2, 6, 25):
        return (
            True,
            "2.6.25",
            (
                f"Milvus {disp} (2.6.16 <= v < 2.6.25) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, unauthenticated etcd config alteration via "
                f"HandleAlterConfig on management port 9091); upgrade to 2.6.25+ and set "
                f"common.security.managementMetricsOnly=true."
            ),
        )

    if (2, 6, 25) <= ver < (3, 0, 0):
        return (
            False,
            "2.6.25",
            (
                f"Milvus {disp} includes the fix for {TARGET_CVE} (>= 2.6.25); ensure "
                f"common.security.managementMetricsOnly=true and restrict port 9091."
            ),
        )

    if (3, 0, 0) <= ver < (3, 0, 3):
        return (
            True,
            "3.0.3",
            (
                f"Milvus {disp} (3.0.0 <= v < 3.0.3) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, unauthenticated etcd config alteration via "
                f"HandleAlterConfig on management port 9091); upgrade to 3.0.3+ and set "
                f"common.security.adminAuthEnabled=true."
            ),
        )

    return (
        False,
        "3.0.3",
        (
            f"Milvus {disp} includes the fix for {TARGET_CVE} (>= 3.0.3); ensure "
            f"common.security.adminAuthEnabled=true and restrict port 9091."
        ),
    )


def _extract_milvus_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    for key in ("managementMetricsOnly", "adminAuthEnabled", "authorizationEnabled"):
        m = re.search(rf"{key}\s*:\s*(true|false)", content, re.IGNORECASE)
        if m:
            indicators[key] = m.group(1).lower()
    return indicators


class MilvusManagementAuditPlugin(BasePlugin):
    name = "milvus_cve_2026_158813_audit"
    description = (
        "Passive version compliance check for Milvus HandleAlterConfig missing "
        "authentication vulnerability (CVE-2026-158813, CVSS 9.3)"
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
                if any(tok in str(v).lower() for tok in ("milvus", "http", "https", "grpc")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "milvus.yaml",
            os.path.join("configs", "milvus.yaml"),
            "values.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
            "go.mod",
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

            indicators.update(_extract_milvus_indicators(content))

            if parsed_ver is None:
                parsed = parse_milvus_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"Milvus version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
                "https"
                if (use_https is True or (use_https is None and port in (443, 8443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}:9091", f"https://{host}"]
        if use_https is False:
            return [f"http://{host}:9091", f"http://{host}:8080", f"http://{host}"]
        return [f"http://{host}:9091", f"https://{host}:9091", f"http://{host}:8080", f"https://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        milvus_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/metrics", "/healthz", "/api/v1/health"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "text/plain,application/json,*/*",
                    },
                )
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(262144).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                low = body.lower()
                if "milvus" in low:
                    milvus_detected = True
                    parsed = parse_milvus_version(body)
                    if parsed:
                        evidence.append(f"Extracted Milvus version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, milvus_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("milvus_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        milvus_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_milvus_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, milvus_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if milvus_detected:
                finding = (
                    "Milvus management/health endpoint detected, but exact version was not "
                    "passively disclosed. Supply `--version` or inspect local configuration via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Milvus version metadata observed."
            else:
                finding = "Could not passively determine Milvus version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if milvus_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Upgrade Milvus to 2.6.25+ (with common.security.managementMetricsOnly=true) "
                    "or 3.0.3+ (with common.security.adminAuthEnabled=true), and firewall management port 9091."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_milvus_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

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
                "remediation": (
                    f"Upgrade Milvus immediately to {fixed} or later, enable "
                    "common.security.managementMetricsOnly (2.6.25+) or common.security.adminAuthEnabled "
                    "(3.0.3+), and isolate management port 9091 from untrusted networks."
                ),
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
            "remediation": "Ensure management port 9091 remains network-isolated.",
            "evidence": evidence,
        }
        if indicators:
            res["config_indicators"] = indicators
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Milvus Management Config Alteration Auth Audit (CVE-2026-158813)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Milvus URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="milvus_version",
        help="Override detected Milvus version (e.g. 2.6.20)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 9091/8080)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Milvus installation or config directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.milvus_version:
        opts["milvus_version"] = args.milvus_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(MilvusManagementAuditPlugin(args.target, opts).run_audit())
