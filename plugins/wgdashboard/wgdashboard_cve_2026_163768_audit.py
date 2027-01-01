#!/usr/bin/env python3
"""
RTMS Audit Plugin — WGDashboard Password Reset Brute-Force Compliance Audit
Target CVE:
  - CVE-2026-163768 (CVSS v4.0: 9.3, Critical):
    WGDashboard 4.3.0 before 4.3.5 contains an improper restriction of excessive
    authentication attempts vulnerability in /client/api/resetPassword that allows
    unauthenticated attackers to brute-force six-digit reset tokens, take over
    client accounts, and access WireGuard private keys.

Affected & Patched Versions:
  - WGDashboard 4.3.0 to < 4.3.5 -> Patched in 4.3.5

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/configuration inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/api/getDashboardVersion`, `/`, `/signin`, and `/client`
(default ports 10086, 443, 80, 8080, 8443).
Does NOT call `/client/api/resetPassword`, submit credentials, or send POST requests.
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


TARGET_CVE = "CVE-2026-163768"
CVSS_SCORE = 9.3
MIN_AFFECTED = (4, 3, 0)
FIXED_VERSION = (4, 3, 5)
FIXED_VERSION_STR = "4.3.5"
DEFAULT_PORTS = (10086, 443, 80, 8080, 8443)


def parse_wgdashboard_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a WGDashboard version string into (major, minor, patch).
    Examples:
      - '4.3.4' -> (4, 3, 4)
      - 'v4.3.5' -> (4, 3, 5)
      - 'WGDashboard v4.3.2' -> (4, 3, 2)
      - '{"status": true, "data": "4.3.4"}' -> (4, 3, 4) (when WGDashboard context present or direct API)
      - 'donaldzou/wgdashboard:v4.3.1' -> (4, 3, 1)
    """
    if not text:
        return None

    clean = text.strip()
    low = clean.lower()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("wgdashboard_version", "dashboard_version", "appVersion", "version", "data"):
                val = str(data.get(key, "")).strip()
                if not val:
                    continue
                if key in ("wgdashboard_version", "dashboard_version") or any(
                    tok in low for tok in ("wgdashboard", "wireguard", "donaldzou")
                ) or (key == "data" and "status" in data and re.fullmatch(r"v?\d+\.\d+\.\d+", val)):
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
        r"(?:donaldzou/wgdashboard|wgdashboard|wg-dashboard|wg_dashboard)[^0-9\r\n]{1,35}v?(\d+)\.(\d+)\.(\d+)",
        r"WGDASHBOARD_(?:IMAGE_TAG|TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)[\"']?",
        r"(?:app_?version|dashboard_?version|version)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)[\"']?",
        r'"(?:wgdashboard_version|dashboard_version|appVersion|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        if idx in (2, 3) and not any(
            tok in low for tok in ("wgdashboard", "wg-dashboard", "wg_dashboard", "donaldzou", "wireguard")
        ):
            continue
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_wgdashboard_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, str, str]:
    """
    Evaluate a WGDashboard version tuple against CVE-2026-163768.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < MIN_AFFECTED:
        return (
            False,
            FIXED_VERSION_STR,
            f"WGDashboard {disp} is below 4.3.0 and is not affected by {TARGET_CVE}.",
        )

    if ver < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"WGDashboard {disp} (4.3.0 <= v < {FIXED_VERSION_STR}) is vulnerable to "
                f"{TARGET_CVE} (CVSS v4.0: {CVSS_SCORE}, unrestricted reset token brute-force "
                f"via /client/api/resetPassword); upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"WGDashboard {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_wgdashboard_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("wgdashboard", "wg-dashboard", "donaldzou", "wgdashboard.conf")):
        indicators["wgdashboard_detected"] = "true"
    if any(tok in low for tok in ("/client", "client_enable", "enable_client", "resetpassword")):
        indicators["client_portal_referenced"] = "true"
    return indicators


class WGDashboardComplianceAuditPlugin(BasePlugin):
    name = "wgdashboard_cve_2026_163768_audit"
    description = (
        "Passive version compliance check for WGDashboard password reset token brute-force "
        "account takeover vulnerability (CVE-2026-163768, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "WGDashboard Client Reset Token Brute-Force Audit (CVE-2026-163768)",
            "description": (
                "Passive version compliance check for WGDashboard excessive authentication "
                "attempts vulnerability in client password reset."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-163768",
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
                if any(tok in str(v).lower() for tok in ("wgdashboard", "wireguard", "http", "https")):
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
                indicators.update(_extract_wgdashboard_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("wgdashboard", "wg-dashboard", "donaldzou"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_wgdashboard_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"WGDashboard version extracted from {os.path.basename(path_str)}: "
                            f"{parsed_ver[0]}.{parsed_ver[1]}.{parsed_ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "wgdashboard.conf",
            "wgd.py",
            "dashboard.py",
            os.path.join("src", "wgd.py"),
            os.path.join("src", "dashboard.py"),
            "package.json",
            "pyproject.toml",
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

            indicators.update(_extract_wgdashboard_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("wgdashboard", "wg-dashboard", "donaldzou")
            ):
                continue

            if parsed_ver is None:
                parsed = parse_wgdashboard_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"WGDashboard version extracted from {fname}: "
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
                if (use_https is False or (use_https is None and port in (80, 8080, 10086)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"http://{host}:10086",
            f"https://{host}:8443",
            f"http://{host}:8080",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        wgd_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/getDashboardVersion", "/", "/signin", "/client"):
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
                is_ver_endpoint = path == "/api/getDashboardVersion" and '"data"' in low and '"status"' in low
                if any(
                    tok in low
                    for tok in (
                        "wgdashboard",
                        "wg-dashboard",
                        "wireguard dashboard",
                        "donaldzou",
                    )
                ) or is_ver_endpoint:
                    wgd_detected = True

                indicators.update(_extract_wgdashboard_indicators(combined))

                if wgd_detected:
                    parsed = parse_wgdashboard_version(body if is_ver_endpoint else combined)
                    if parsed is not None:
                        evidence.append(f"Extracted WGDashboard version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, wgd_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("wgdashboard_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        wgd_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_wgdashboard_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, wgd_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "WGDashboard instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if wgd_detected
                else (
                    "Target endpoint responsive, but no WGDashboard version metadata observed."
                    if service_responsive
                    else "Could not passively determine WGDashboard version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if wgd_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade WGDashboard to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_wgdashboard_version(*parsed)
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
                    f"Upgrade WGDashboard immediately to {fixed} or later and restrict "
                    f"external network exposure of administrative and client interfaces."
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
        description="WGDashboard Client Reset Token Brute-Force Audit (CVE-2026-163768)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target WGDashboard hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="wgdashboard_version",
        help="Override detected WGDashboard version (e.g. 4.3.4)",
    )
    parser.add_argument("--port", type=int, help="Optional WGDashboard HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local WGDashboard deployment/manifest directory or file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.wgdashboard_version:
        opts["wgdashboard_version"] = args.wgdashboard_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(WGDashboardComplianceAuditPlugin(args.target, opts).run_audit())
