#!/usr/bin/env python3
"""
RTMS Audit Plugin — NocoBase Repository Collection Authorization Bypass Audit
Target CVE:
  - CVE-2026-163905 (CVSS v4.0: 9.3, Critical): NocoBase before 2.2.59 contains
    an incorrect authorization vulnerability in the `@nocobase/database` Repository
    that allows authenticated users (including self-sign-up users) to access
    unauthorized collections by supplying a `targetCollection` or
    `values.__collection` override, disclosing user data and enabling privilege
    escalation to the admin role.

Affected & Patched Versions:
  - NocoBase < 2.2.59 -> Patched in 2.2.59+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/api/app:getInfo`, `/api/app:getLang`, `/`, and `/admin`
(default ports 13000, 443, 80, 8080, 8443, 3000).
Does NOT register accounts, sign in, query `uiSchemaTemplates:get`, or send
`targetCollection` / `values.__collection` parameters.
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


TARGET_CVE = "CVE-2026-163905"
CVSS_SCORE = 9.3
FIXED_VERSION = (2, 2, 59)
FIXED_VERSION_STR = "2.2.59"
DEFAULT_PORTS = (13000, 443, 80, 8080, 8443, 3000)


def parse_nocobase_version(
    text: str, allow_bare: bool = True
) -> Optional[Tuple[int, int, int, str]]:
    """
    Parse a NocoBase version string into (major, minor, patch, prerelease).
    Examples:
      - '2.2.58' -> (2, 2, 58, '')
      - 'v2.2.59' -> (2, 2, 59, '')
      - '2.2.59-alpha.1' -> (2, 2, 59, 'alpha.1')
      - '{"data": {"version": "2.2.58", "lang": "en-US"}}' -> (2, 2, 58, '')
      - 'nocobase/nocobase:2.2.57' -> (2, 2, 57, '')
    """
    if not text:
        return None

    clean = text.strip()
    low = clean.lower()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            candidates: List[Dict] = [data]
            if isinstance(data.get("data"), dict):
                candidates.insert(0, data["data"])
            has_ctx = any(
                k in low
                for k in ("nocobase", "@nocobase/", "dialect", "app:getinfo", "maintainers")
            ) or (
                isinstance(data.get("data"), dict)
                and "version" in data["data"]
                and any(k in data["data"] for k in ("lang", "name", "database", "theme"))
            )
            for obj in candidates:
                ver_val = str(obj.get("nocobase_version") or obj.get("version") or "").strip()
                if ver_val and (has_ctx or "nocobase_version" in obj):
                    m_json = re.search(
                        r"\bv?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?\b", ver_val
                    )
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                            (m_json.group(4) or "").lower(),
                        )
                for dep_key in ("dependencies", "devDependencies", "packages"):
                    deps = obj.get(dep_key)
                    if isinstance(deps, dict):
                        for pkg_name in (
                            "@nocobase/server",
                            "@nocobase/app",
                            "@nocobase/database",
                            "nocobase",
                        ):
                            pkg_ver = str(deps.get(pkg_name, "")).strip()
                            if pkg_ver:
                                m_dep = re.search(
                                    r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?", pkg_ver
                                )
                                if m_dep:
                                    return (
                                        int(m_dep.group(1)),
                                        int(m_dep.group(2)),
                                        int(m_dep.group(3)),
                                        (m_dep.group(4) or "").lower(),
                                    )
    except Exception:
        pass

    patterns = [
        r"(?:nocobase/nocobase|@nocobase/(?:server|app|database)|nocobase)[^0-9\r\n]{1,35}v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?",
        r"NOCOBASE_(?:IMAGE_TAG|TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?[\"']?",
        r'"(?:nocobase_version|appVersion|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?"',
    ]
    if allow_bare:
        patterns.append(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.+]+))?\s*$")

    for idx, pat in enumerate(patterns):
        if idx == 2 and "nocobase" not in low:
            continue
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                (m.group(4) or "").lower(),
            )
    return None


def format_nocobase_version(
    major: int, minor: int, patch: int, prerelease: str = ""
) -> str:
    base = f"{major}.{minor}.{patch}"
    return f"{base}-{prerelease}" if prerelease else base


def evaluate_nocobase_version(
    major: int, minor: int, patch: int, prerelease: str = ""
) -> Tuple[bool, str, str]:
    """
    Evaluate a NocoBase version against CVE-2026-163905 (< 2.2.59).
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    pre = (prerelease or "").lower()
    disp = format_nocobase_version(major, minor, patch, pre)

    if ver < FIXED_VERSION or (ver == FIXED_VERSION and bool(pre)):
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"NocoBase {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, incorrect authorization in @nocobase/database "
                f"Repository allowing collection override and privilege escalation); "
                f"upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"NocoBase {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_nocobase_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("nocobase", "@nocobase/database", "@nocobase/server")):
        indicators["nocobase_detected"] = "true"
    if any(tok in low for tok in ("allow_signup", "register", "signup", "sign-up")):
        indicators["self_signup_referenced"] = "true"
    return indicators


class NocoBaseComplianceAuditPlugin(BasePlugin):
    name = "nocobase_cve_2026_163905_audit"
    description = (
        "Passive version compliance check for NocoBase @nocobase/database Repository "
        "authorization bypass vulnerability (CVE-2026-163905, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "NocoBase Repository Collection Authorization Bypass Audit (CVE-2026-163905)",
            "description": (
                "Passive version compliance check for NocoBase @nocobase/database "
                "incorrect authorization vulnerability."
            ),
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
                if any(tok in str(v).lower() for tok in ("nocobase", "node", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
    ) -> Tuple[Optional[Tuple[int, int, int, str]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int, str]] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_nocobase_indicators(content))
                if "nocobase" in content.lower():
                    parsed_ver = parse_nocobase_version(content, allow_bare=False)
                    if parsed_ver is not None:
                        evidence.append(
                            f"NocoBase version extracted from {os.path.basename(path_str)}: "
                            f"{format_nocobase_version(*parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "package.json",
            "lerna.json",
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

            indicators.update(_extract_nocobase_indicators(content))
            if "nocobase" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_nocobase_version(content, allow_bare=False)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"NocoBase version extracted from {fname}: "
                        f"{format_nocobase_version(*parsed)}"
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
                if (use_https is False or (use_https is None and port in (80, 3000, 8080, 13000)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"http://{host}:13000",
            f"https://{host}:8443",
            f"http://{host}:8080",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int, str]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        nocobase_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/app:getInfo", "/api/app:getLang", "/", "/admin"):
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
                is_info_endpoint = (
                    path == "/api/app:getInfo"
                    and '"version"' in low
                    and ('"data"' in low or '"lang"' in low or "nocobase" in low)
                )
                if "nocobase" in low or is_info_endpoint:
                    nocobase_detected = True

                indicators.update(_extract_nocobase_indicators(combined))

                if nocobase_detected:
                    parsed = parse_nocobase_version(
                        body if is_info_endpoint else combined, allow_bare=False
                    )
                    if parsed is not None:
                        evidence.append(f"Extracted NocoBase version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, nocobase_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("nocobase_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        nocobase_detected = False
        parsed: Optional[Tuple[int, int, int, str]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_nocobase_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, nocobase_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "NocoBase instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if nocobase_detected
                else (
                    "Target endpoint responsive, but no NocoBase version metadata observed."
                    if service_responsive
                    else "Could not passively determine NocoBase version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if nocobase_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade NocoBase to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_nocobase_version(*parsed)
        ver_display = format_nocobase_version(*parsed)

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
                    f"Upgrade NocoBase immediately to {fixed} or later, and review user "
                    "accounts/roles for unauthorized privilege escalation."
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
        description="NocoBase Repository Authorization Bypass Audit (CVE-2026-163905)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target NocoBase hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="nocobase_version",
        help="Override detected NocoBase version (e.g. 2.2.58)",
    )
    parser.add_argument("--port", type=int, help="Optional NocoBase HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local NocoBase deployment/manifest directory or file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.nocobase_version:
        opts["nocobase_version"] = args.nocobase_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(NocoBaseComplianceAuditPlugin(args.target, opts).run_audit())
