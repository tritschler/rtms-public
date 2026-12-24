#!/usr/bin/env python3
"""
RTMS Audit Plugin — Open WebUI Terminal Preview Proxy Path Normalization Audit
Target CVE:
  - CVE-2026-154786 (CVSS v3.1: 9.6, Critical):
    Starting in Open WebUI 0.13.0 and prior to 0.13.5, the Browser tab's terminal
    preview proxy normalizes the page path only after adding the preview-session
    prefix. With Tool Servers enabled, an attacker-controlled page opened by a user
    with access to a configured terminal server can escape the preview path and reach
    non-administrative terminal API operations using the connection's credentials.

Affected & Patched Versions:
  - Open WebUI 0.13.0 - 0.13.4 -> Patched in 0.13.5

Strictly read-only passive version compliance check via supplied version (`--version`),
local Open WebUI installation/configuration inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/api/version`, `/api/config`, and `/`
(default ports 8080, 3000, 443, 80, 8443).
Does NOT interact with terminal servers, preview proxies, or authentication endpoints.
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


TARGET_CVE = "CVE-2026-154786"
CVSS_SCORE = 9.6
DEFAULT_PORTS = (8080, 3000, 443, 80, 8443)


def parse_open_webui_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Open WebUI version string into (major, minor, patch).
    Examples:
      - '0.13.4' -> (0, 13, 4)
      - 'v0.13.5' -> (0, 13, 5)
      - '{"version":"0.13.2"}' -> (0, 13, 2)
      - 'ghcr.io/open-webui/open-webui:0.13.1' -> (0, 13, 1)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("open_webui_version", "version"):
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
        r'"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"(?:open-webui/open-webui|open-webui|open_webui)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_open_webui_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate an Open WebUI version tuple against CVE-2026-154786.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < (0, 13, 0):
        return (
            False,
            "0.13.5",
            f"Open WebUI {disp} is below 0.13.0 and is not affected by {TARGET_CVE}.",
        )

    if ver < (0, 13, 5):
        return (
            True,
            "0.13.5",
            (
                f"Open WebUI {disp} (0.13.0 <= v < 0.13.5) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, terminal preview proxy path normalization bypass "
                f"when Tool Servers are enabled); upgrade to 0.13.5 or later."
            ),
        )

    return (
        False,
        "0.13.5",
        f"Open WebUI {disp} is patched (>= 0.13.5) against {TARGET_CVE}.",
    )


def _extract_open_webui_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    m_ts = re.search(r"ENABLE_TOOL_SERVERS\s*[:=]\s*(true|false)", content, re.IGNORECASE)
    if m_ts:
        indicators["enable_tool_servers"] = m_ts.group(1).lower()
    if re.search(r"TOOL_SERVER_CONNECTIONS|TERMINAL_SERVER", content, re.IGNORECASE):
        indicators["tool_or_terminal_config"] = "present"
    return indicators


class OpenWebUIAuditPlugin(BasePlugin):
    name = "open_webui_cve_2026_154786_audit"
    description = (
        "Passive version compliance check for Open WebUI terminal preview proxy "
        "path normalization vulnerability (CVE-2026-154786, CVSS 9.6)"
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
                if any(tok in str(v).lower() for tok in ("webui", "open-webui", "http", "https")):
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
            "package.json",
            "pyproject.toml",
            "docker-compose.yml",
            "docker-compose.yaml",
            ".env",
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

            indicators.update(_extract_open_webui_indicators(content))

            if fname in ("package.json", "pyproject.toml") and "open-webui" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_open_webui_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"Open WebUI version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
            return [f"https://{host}", f"https://{host}:8080", f"https://{host}:3000"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}:3000", f"http://{host}"]
        return [
            f"http://{host}:8080",
            f"http://{host}:3000",
            f"https://{host}",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        webui_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            ver_from_api: Optional[Tuple[int, int, int]] = None
            ver_api_url = ""
            for path in ("/api/config", "/api/version", "/"):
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
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(131072).decode("utf-8", errors="ignore")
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
                if (
                    "open webui" in low
                    or "open-webui" in low
                    or (
                        path == "/api/config"
                        and '"default_models"' in low
                        and '"version"' in low
                    )
                ):
                    webui_detected = True

                parsed = parse_open_webui_version(body)
                if path == "/api/version" and parsed is not None:
                    if webui_detected:
                        evidence.append(f"Extracted Open WebUI version from passive GET {url}")
                        return parsed, True, True, indicators, evidence
                    ver_from_api = parsed
                    ver_api_url = url
                elif webui_detected and parsed is not None:
                    evidence.append(f"Extracted Open WebUI version from passive GET {url}")
                    return parsed, True, True, indicators, evidence

            if webui_detected and ver_from_api is not None:
                evidence.append(f"Extracted Open WebUI version from passive GET {ver_api_url}")
                return ver_from_api, True, True, indicators, evidence

        return None, service_responsive, webui_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("open_webui_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        webui_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_open_webui_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, webui_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if webui_detected:
                finding = (
                    "Open WebUI instance detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local installation via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Open WebUI version metadata observed."
            else:
                finding = "Could not passively determine Open WebUI version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if webui_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Upgrade Open WebUI to 0.13.5 or later (and update any pinned uvx/npx "
                    "tool configurations)."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_open_webui_version(*parsed)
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
                    f"Upgrade Open WebUI immediately to {fixed} or later. "
                    "Review configured terminal server connections and rotate credentials if exposed."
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
            "remediation": "No action required.",
            "evidence": evidence,
        }
        if indicators:
            res["config_indicators"] = indicators
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Open WebUI Terminal Preview Proxy Path Normalization Audit (CVE-2026-154786)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Open WebUI URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="open_webui_version",
        help="Override detected Open WebUI version (e.g. 0.13.4)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 8080/3000/443/80)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Open WebUI installation or config directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.open_webui_version:
        opts["open_webui_version"] = args.open_webui_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(OpenWebUIAuditPlugin(args.target, opts).run_audit())
