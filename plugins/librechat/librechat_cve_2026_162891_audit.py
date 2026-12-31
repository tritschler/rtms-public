#!/usr/bin/env python3
"""
RTMS Audit Plugin — LibreChat Discord/OpenID Email Verification Auth Bypass Audit
Target CVE:
  - CVE-2026-162891 (CVSS v4.0: 9.3, Critical):
    LibreChat before 0.9.0 contains an authentication bypass vulnerability that
    allows unauthenticated attackers to sign in as other users by supplying
    unverified provider emails during Discord or OpenID login.

Affected & Patched Versions:
  - LibreChat < 0.9.0 -> Patched in 0.9.0

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/api/config`, `/api/health`, `/`, and `/health`
(default ports 3080, 443, 80, 8080, 8443).
Does NOT attempt OAuth/OpenID authentication, registration, or state-changing requests.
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


TARGET_CVE = "CVE-2026-162891"
CVSS_SCORE = 9.3
FIXED_VERSION = (0, 9, 0)
FIXED_VERSION_STR = "0.9.0"
DEFAULT_PORTS = (3080, 443, 80, 8080, 8443)


def parse_librechat_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a LibreChat version string into (major, minor, patch).
    Examples:
      - '0.8.9' -> (0, 8, 9)
      - 'v0.9.0' -> (0, 9, 0)
      - '{"appTitle":"LibreChat","version":"0.8.5"}' -> (0, 8, 5)
      - 'ghcr.io/danny-avila/librechat:v0.8.3' -> (0, 8, 3)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("librechat_version", "appVersion", "version"):
                val = str(data.get(key, "")).strip()
                if val and (
                    key != "version"
                    or any(
                        tok in clean.lower()
                        for tok in ("librechat", "danny-avila", "openidlogin", "discordlogin")
                    )
                ):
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
        r"(?:danny-avila/librechat(?:-dev|-api)?|librechat)[^0-9\r\n]{1,35}v?(\d+)\.(\d+)\.(\d+)",
        r"LIBRECHAT_(?:IMAGE_TAG|TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)[\"']?",
        r'"(?:librechat_version|appVersion|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        if idx == 2 and not any(
            tok in clean.lower()
            for tok in ("librechat", "danny-avila", "openidlogin", "discordlogin")
        ):
            continue
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_librechat_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, str, str]:
    """
    Evaluate a LibreChat version tuple against CVE-2026-162891.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"LibreChat {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, authentication bypass via unverified Discord or "
                f"OpenID provider emails); upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"LibreChat {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_librechat_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("librechat", "danny-avila/librechat", "openidlogin", "discordlogin")):
        indicators["librechat_detected"] = "true"
    if re.search(r'"discordLoginEnabled"\s*:\s*true|DISCORD_CLIENT_ID', content, re.IGNORECASE):
        indicators["discord_oauth_configured"] = "true"
    if re.search(r'"openidLoginEnabled"\s*:\s*true|OPENID_CLIENT_ID', content, re.IGNORECASE):
        indicators["openid_oauth_configured"] = "true"
    return indicators


class LibreChatComplianceAuditPlugin(BasePlugin):
    name = "librechat_cve_2026_162891_audit"
    description = (
        "Passive version compliance check for LibreChat Discord/OpenID unverified email "
        "authentication bypass vulnerability (CVE-2026-162891, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "LibreChat OAuth/OpenID Email Verification Auth Bypass Audit (CVE-2026-162891)",
            "description": (
                "Passive version compliance check for LibreChat authentication bypass "
                "via unverified Discord or OpenID provider email claims."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-162891",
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
                if any(tok in str(v).lower() for tok in ("librechat", "http", "https")):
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
                indicators.update(_extract_librechat_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("librechat", "danny-avila"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_librechat_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"LibreChat version extracted from {os.path.basename(path_str)}: "
                            f"{parsed_ver[0]}.{parsed_ver[1]}.{parsed_ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "package.json",
            "librechat.yaml",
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

            indicators.update(_extract_librechat_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("librechat", "danny-avila")
            ):
                continue

            if parsed_ver is None:
                parsed = parse_librechat_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"LibreChat version extracted from {fname}: "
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
                if (use_https is False or (use_https is None and port in (80, 3080, 8080)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"http://{host}:3080",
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
        librechat_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/config", "/api/health", "/", "/health"):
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
                if any(
                    tok in low
                    for tok in ("librechat", "danny-avila", "openidloginenabled", "discordloginenabled")
                ):
                    librechat_detected = True

                indicators.update(_extract_librechat_indicators(combined))

                if librechat_detected:
                    parsed = parse_librechat_version(body if path == "/api/config" else combined)
                    if parsed is None:
                        parsed = parse_librechat_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted LibreChat version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, librechat_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("librechat_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        librechat_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_librechat_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, librechat_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "LibreChat instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if librechat_detected
                else (
                    "Target endpoint responsive, but no LibreChat version metadata observed."
                    if service_responsive
                    else "Could not passively determine LibreChat version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if librechat_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade LibreChat to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_librechat_version(*parsed)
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
                    f"Upgrade LibreChat immediately to {fixed} or later to enforce "
                    f"verified email checks for Discord and OpenID authentication."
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
        description="LibreChat OAuth/OpenID Email Verification Auth Bypass Audit (CVE-2026-162891)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target LibreChat hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="librechat_version",
        help="Override detected LibreChat version (e.g. 0.8.9)",
    )
    parser.add_argument("--port", type=int, help="Optional LibreChat HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local LibreChat deployment/manifest directory or file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.librechat_version:
        opts["librechat_version"] = args.librechat_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(LibreChatComplianceAuditPlugin(args.target, opts).run_audit())
