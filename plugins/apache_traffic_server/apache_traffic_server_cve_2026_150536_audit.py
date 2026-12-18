#!/usr/bin/env python3
"""
RTMS Audit Plugin — Apache Traffic Server (ATS) Multi-CVE Critical Compliance Audit
Target CVEs (6 Critical CVEs, CVSS v4.0: 9.1–9.2):
  - CVE-2026-150536 (CVSS v4.0: 9.2, Critical): Header name hash/length collision
    allowing HTTP request smuggling (9.0.0–9.2.16, 10.0.0–10.1.5, 10.2.0–10.2.1).
  - CVE-2026-150531 (CVSS v4.0: 9.2, Critical): Stack buffer overflow when caching
    an oversized OCSP response with OCSP stapling enabled (9.0.0–9.2.16, 10.0.0–10.1.5, 10.2.0–10.2.1).
  - CVE-2026-150537 (CVSS v4.0: 9.1, Critical): Origin TLS certificate validation bypass
    when DNS subjectAltName mismatches but Common Name matches (9.0.0–9.2.16, 10.0.0–10.1.5, 10.2.0–10.2.1).
  - CVE-2026-150549 (CVSS v4.0: 9.2, Critical): Stack buffer overflow in experimental
    stale_response plugin (10.0.0–10.1.5, 10.2.0–10.2.1).
  - CVE-2026-150532 (CVSS v4.0: 9.2, Critical): Out-of-bounds stack write in prefetch
    plugin (10.0.0–10.1.5, 10.2.0–10.2.1).
  - CVE-2026-150523 (CVSS v4.0: 9.2, Critical): Memory management / concurrency defect
    in experimental wasm plugin (10.0.0–10.1.5, 10.2.0–10.2.1).

Patched Versions:
  - Branch 9.x:  9.2.17+
  - Branch 10.x: 10.2.2+

Strictly read-only passive version compliance check via supplied version (`--version`),
local configuration/container directory inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `HEAD`/`GET` inspection of passive `Server` (`ATS/...`) and `Via`
(`ApacheTrafficServer/...`) headers.
Does NOT send malformed headers, smuggling probes, OCSP payloads, or plugin triggers.
"""

import argparse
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


ATS_9X_CVES: List[str] = [
    "CVE-2026-150536",
    "CVE-2026-150531",
    "CVE-2026-150537",
]

ATS_10X_ONLY_CVES: List[str] = [
    "CVE-2026-150549",
    "CVE-2026-150532",
    "CVE-2026-150523",
]

ATS_ALL_CVES: List[str] = ATS_9X_CVES + ATS_10X_ONLY_CVES
MAX_CVSS = 9.2


def parse_ats_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Apache Traffic Server version string from HTTP headers, CLI output,
    or container manifests into (major, minor, patch).
    Examples:
      - '10.2.1' -> (10, 2, 1)
      - 'ATS/9.2.16' -> (9, 2, 16)
      - 'http/1.1 edge01 (ApacheTrafficServer/10.1.5 [uScMsSf])' -> (10, 1, 5)
      - 'FROM apache/trafficserver:10.2.0' -> (10, 2, 0)
      - 'Apache Traffic Server - traffic_server - 9.2.17' -> (9, 2, 17)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"(?:ApacheTrafficServer|Apache\s+Traffic\s+Server|trafficserver|traffic_server|ATS)[/\s:_-]+(?:[^\d\r\n]{0,20})?v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-._+][0-9a-zA-Z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_ats_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate Apache Traffic Server version (major, minor, patch) against the 6 critical CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if (9, 0, 0) <= ver <= (9, 2, 16):
        return (
            True,
            list(ATS_9X_CVES),
            MAX_CVSS,
            "9.2.17",
            (
                f"Apache Traffic Server {disp} (9.0.0–9.2.16) is vulnerable to "
                f"{', '.join(ATS_9X_CVES)} (max CVSS v4.0: {MAX_CVSS})."
            ),
        )

    if (10, 0, 0) <= ver <= (10, 1, 5) or (10, 2, 0) <= ver <= (10, 2, 1):
        return (
            True,
            list(ATS_ALL_CVES),
            MAX_CVSS,
            "10.2.2",
            (
                f"Apache Traffic Server {disp} is within the affected 10.x range "
                f"(10.0.0–10.1.5 / 10.2.0–10.2.1) and vulnerable to {', '.join(ATS_ALL_CVES)} "
                f"(max CVSS v4.0: {MAX_CVSS})."
            ),
        )

    if major == 9 and ver >= (9, 2, 17):
        return (
            False,
            [],
            0.0,
            "9.2.17",
            f"Apache Traffic Server {disp} is patched (>= 9.2.17) on the 9.x branch.",
        )

    if ver >= (10, 2, 2):
        return (
            False,
            [],
            0.0,
            "10.2.2",
            f"Apache Traffic Server {disp} is patched (>= 10.2.2) against all 6 critical CVEs.",
        )

    if ver < (9, 0, 0):
        return (
            False,
            [],
            0.0,
            "9.2.17 / 10.2.2",
            (
                f"Apache Traffic Server {disp} is on an older/EOL branch outside the NVD affected "
                "9.0.0–9.2.16 / 10.0.0–10.2.1 ranges; upgrading to 9.2.17+ or 10.2.2+ is recommended."
            ),
        )

    return (
        False,
        [],
        0.0,
        "10.2.2",
        f"Apache Traffic Server {disp} is outside the listed NVD vulnerable ranges (upgrade to 10.2.2+ recommended).",
    )


class ApacheTrafficServerAuditPlugin(BasePlugin):
    name = "apache_traffic_server_cve_2026_150536_audit"
    description = (
        "Passive version compliance check for Apache Traffic Server multi-CVE critical vulnerabilities "
        "(CVE-2026-150536, CVE-2026-150531, CVE-2026-150537, CVE-2026-150549, CVE-2026-150532, CVE-2026-150523; CVSS 9.2)"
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
            "cve": "CVE-2026-150536",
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
            return bool(ports & {80, 443, 8080, 8443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 8080, 8443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("http", "ats", "traffic", "proxy", "cdn")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[str], List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        found_version: Optional[str] = None

        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, indicators

        candidate_files = (
            "Dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
            "Chart.yaml",
            "values.yaml",
            "plugin.config",
            "records.yaml",
            "records.config",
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

            if fname == "plugin.config":
                active_lines = [
                    ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")
                ]
                joined = "\n".join(active_lines).lower()
                for plugin_name in ("stale_response", "prefetch", "wasm"):
                    if plugin_name in joined:
                        indicators[f"plugin_{plugin_name}"] = "enabled"
                        evidence.append(f"Config indicator in plugin.config: {plugin_name} enabled")

            if fname in ("records.yaml", "records.config"):
                if re.search(
                    r"ocsp(?:\.enabled|\s*:\s*\n\s+enabled)\s*(?:INT\s+|:\s*)?(?:1|true)",
                    content,
                    re.IGNORECASE,
                ):
                    indicators["ocsp_stapling"] = "enabled"
                    evidence.append(f"Config indicator in {fname}: OCSP stapling enabled")

            if not found_version:
                parsed = parse_ats_version(content)
                if parsed:
                    found_version = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Apache Traffic Server version extracted from {fname}: {found_version}")

        return found_version, evidence, indicators

    def _build_candidate_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip()
        if clean.startswith(("http://", "https://")):
            return [clean.rstrip("/") + "/"]

        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}/"]

        if use_https is True:
            return [f"https://{host}/"]
        if use_https is False:
            return [f"http://{host}/"]

        return [f"https://{host}/", f"http://{host}/"]

    def _probe_http_headers(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[str], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        ats_detected = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        urls = self._build_candidate_urls(target, port, use_https)
        for url in urls:
            for method in ("HEAD", "GET"):
                req = urllib.request.Request(
                    url,
                    method=method,
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                except Exception as e:
                    evidence.append(f"Passive {method} {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                via_hdr = headers.get("via", "")
                if server_hdr:
                    evidence.append(f"{url} Server: {server_hdr}")
                if via_hdr:
                    evidence.append(f"{url} Via: {via_hdr}")

                combined = f"{server_hdr} {via_hdr}".lower()
                if any(tok in combined for tok in ("ats", "apachetrafficserver", "trafficserver")):
                    ats_detected = True

                for hdr_val in (server_hdr, via_hdr):
                    parsed = parse_ats_version(hdr_val)
                    if parsed:
                        return f"{parsed[0]}.{parsed[1]}.{parsed[2]}", True, True, evidence

                if server_hdr or via_hdr:
                    break

        return None, service_responsive, ats_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("ats_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        ats_detected = False

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, service_responsive, ats_detected, probe_ev = self._probe_http_headers(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not raw_version:
            if ats_detected:
                finding = (
                    "Apache Traffic Server detected via HTTP headers, but exact version is redacted. "
                    "Verify version locally (`traffic_server -V`) or pass `--version`."
                )
            elif service_responsive:
                finding = (
                    "HTTP/HTTPS endpoint responsive, but no Apache Traffic Server version header observed."
                )
            else:
                finding = "Could not passively determine Apache Traffic Server version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ATS_ALL_CVES),
                "severity": "MEDIUM" if ats_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Verify installed Apache Traffic Server version (`traffic_server -V`) and upgrade "
                    "to 9.2.17+ (9.x branch) or 10.2.2+ (10.x branch)."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        parsed = parse_ats_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ATS_ALL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Apache Traffic Server version format: '{raw_version}'.",
                "remediation": "Verify version and upgrade Apache Traffic Server to 9.2.17+ or 10.2.2+.",
                "evidence": evidence,
            }

        vuln, matched_cves, max_cvss, fixed, reason = evaluate_ats_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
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
                    f"Upgrade Apache Traffic Server immediately to version {fixed} or later. "
                    "Audit enabled experimental plugins (`stale_response`, `wasm`), `prefetch` options, "
                    "and OCSP stapling / origin TLS validation settings."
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
            "cve": list(ATS_ALL_CVES),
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
        description=(
            "Apache Traffic Server Multi-CVE Critical Compliance Audit "
            "(CVE-2026-150536 / 150531 / 150537 / 150549 / 150532 / 150523)"
        )
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname/IP, or local project/config directory"
    )
    parser.add_argument(
        "--version", dest="ats_version", help="Override detected ATS version string (e.g. 10.2.1)"
    )
    parser.add_argument("--port", type=int, help="Optional target HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing Dockerfile, compose files, plugin.config, or records.yaml",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.ats_version:
        opts["ats_version"] = args.ats_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ApacheTrafficServerAuditPlugin(args.target, opts).run_audit())
