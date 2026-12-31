#!/usr/bin/env python3
"""
RTMS Audit Plugin — Kroki Server TikZ Rendering Command Execution Audit
Target CVE:
  - CVE-2026-162920 (CVSS v3.1: 9.8, Critical):
    Kroki Server before 0.37.1 has an unauthenticated remote command execution
    vulnerability in the default TikZ rendering endpoint due to virtual-font
    resolution in the temporary working directory during DVI-to-SVG conversion.

Affected & Patched Versions:
  - Kroki Server < 0.37.1 -> Patched in 0.37.1

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/health`, `/`, and `/info`
(default ports 8000, 8080, 443, 80, 8443).
Does NOT submit diagram payloads or invoke POST rendering endpoints.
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


TARGET_CVE = "CVE-2026-162920"
CVSS_SCORE = 9.8
FIXED_VERSION = (0, 37, 1)
FIXED_VERSION_STR = "0.37.1"
DEFAULT_PORTS = (8000, 8080, 443, 80, 8443)


def parse_kroki_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Kroki Server version string into (major, minor, patch).
    Examples:
      - '0.37.0' -> (0, 37, 0)
      - 'v0.37.1' -> (0, 37, 1)
      - '{"status":"pass","version":{"kroki":{"number":"0.37.0"}}}' -> (0, 37, 0)
      - 'yuzutech/kroki:0.36.0' -> (0, 36, 0)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            ver_obj = data.get("version")
            if isinstance(ver_obj, dict):
                kroki_obj = ver_obj.get("kroki")
                if isinstance(kroki_obj, dict):
                    num = str(kroki_obj.get("number", "")).strip()
                    m_num = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", num)
                    if m_num:
                        return (
                            int(m_num.group(1)),
                            int(m_num.group(2)),
                            int(m_num.group(3)),
                        )
            for key in ("kroki_version", "appVersion", "version"):
                val = data.get(key)
                if isinstance(val, str) and (
                    key != "version" or "kroki" in clean.lower() or "yuzutech" in clean.lower()
                ):
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val.strip())
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
    except Exception:
        pass

    patterns = [
        r'"kroki"\s*:\s*\{[^}]*"number"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"(?:yuzutech/kroki|kroki-server|kroki)[^0-9\r\n]{1,30}v?(\d+)\.(\d+)\.(\d+)",
        r"KROKI_(?:IMAGE_TAG|TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)[\"']?",
        r"(?:<version>|appVersion\s*:\s*[\"']?)v?(\d+)\.(\d+)\.(\d+)",
        r'"(?:kroki_version|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        if idx in (3, 4) and not any(tok in clean.lower() for tok in ("kroki", "yuzutech")):
            continue
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_kroki_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, str, str]:
    """
    Evaluate a Kroki Server version tuple against CVE-2026-162920.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"Kroki Server {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated remote command execution in the "
                f"default TikZ rendering pipeline); upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"Kroki Server {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_kroki_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("kroki", "yuzutech/kroki", "dvisvgm")):
        indicators["kroki_detected"] = "true"
    if "tikz" in low:
        indicators["tikz_mentioned"] = "true"
    if "kroki_safe_mode" in low:
        indicators["safe_mode_configured"] = "true"
    return indicators


class KrokiComplianceAuditPlugin(BasePlugin):
    name = "kroki_cve_2026_162920_audit"
    description = (
        "Passive version compliance check for Kroki Server TikZ rendering pipeline "
        "unauthenticated command execution vulnerability (CVE-2026-162920, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Kroki Server TikZ Rendering RCE Compliance Audit (CVE-2026-162920)",
            "description": (
                "Passive version compliance check for Kroki Server unauthenticated "
                "remote command execution in the default TikZ rendering endpoint."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-162920",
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
                if any(tok in str(v).lower() for tok in ("kroki", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
    ) -> Tuple[Optional[Tuple[int, int, int]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int]] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_kroki_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("kroki", "yuzutech"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_kroki_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"Kroki Server version extracted from {os.path.basename(path_str)}: "
                            f"{parsed_ver[0]}.{parsed_ver[1]}.{parsed_ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "pom.xml",
            "gradle.properties",
            "package.json",
            "Chart.yaml",
            "values.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
            "Dockerfile",
            ".env",
            "sbom.json",
            "bom.json",
            "cyclonedx.json",
            "spdx.json",
            "inventory.json",
            "inventory.yml",
        )
        for fname in candidate_files:
            fpath = os.path.join(path_str, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            indicators.update(_extract_kroki_indicators(content))
            if fname != "VERSION" and not any(tok in content.lower() for tok in ("kroki", "yuzutech")):
                continue

            if parsed_ver is None:
                parsed = parse_kroki_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"Kroki Server version extracted from {fname}: "
                        f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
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
                if (use_https is False or (use_https is None and port in (80, 8000, 8080)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"http://{host}:8000",
            f"https://{host}",
            f"http://{host}:8080",
            f"https://{host}:8443",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        kroki_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/health", "/", "/info"):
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
                headers_blob = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                        body = resp.read(131072).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    if e.headers:
                        headers_blob = "\n".join(f"{k}: {v}" for k, v in e.headers.items())
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                combined = f"{headers_blob}\n{body}"
                low = combined.lower()
                if any(tok in low for tok in ("kroki", "yuzutech")):
                    kroki_detected = True

                indicators.update(_extract_kroki_indicators(combined))

                if kroki_detected:
                    parsed = parse_kroki_version(body if path == "/health" else combined)
                    if parsed is None and path != "/health":
                        parsed = parse_kroki_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted Kroki Server version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, kroki_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("kroki_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        kroki_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_kroki_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, kroki_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "Kroki Server instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if kroki_detected
                else (
                    "Target endpoint responsive, but no Kroki Server version metadata observed."
                    if service_responsive
                    else "Could not passively determine Kroki Server version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if kroki_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade Kroki Server to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_kroki_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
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
                    f"Upgrade Kroki Server immediately to {fixed} or later, which isolates "
                    f"DVI-to-SVG rendering into a clean directory."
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
            "cve": TARGET_CVE,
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
        description="Kroki Server TikZ Rendering RCE Compliance Audit (CVE-2026-162920)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Kroki Server hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="kroki_version",
        help="Override detected Kroki Server version (e.g. 0.37.0)",
    )
    parser.add_argument("--port", type=int, help="Optional Kroki Server HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Kroki deployment/manifest directory or file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.kroki_version:
        opts["kroki_version"] = args.kroki_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(KrokiComplianceAuditPlugin(args.target, opts).run_audit())
