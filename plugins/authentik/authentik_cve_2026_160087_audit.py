#!/usr/bin/env python3
"""
RTMS Audit Plugin — authentik OAuth2 Federated JWT & Proxy Outpost Auth Bypass Audit
Target CVEs:
  - CVE-2026-160087 (CVSS v4.0: 9.4, Critical):
    authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication
    bypass vulnerability in OAuth2 federated JWT handling that matches users only by
    username.
  - CVE-2026-160086 (CVSS v4.0: 9.3, Critical):
    authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication
    bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets
    requests skip session checks.

Affected & Patched Versions:
  - authentik < 2026.5.9          -> Patched in 2026.5.9
  - authentik 2026.8.0 - 2026.8.6 -> Patched in 2026.8.7

Strictly read-only passive version compliance check via supplied version (`--version`),
local authentik deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/api/v3/root/config/`, `/api/v3/admin/version/`, `/`, and
`/if/flow/default-authentication-flow/` (default ports 443, 9443, 9000, 80, 8080, 8443).
Does NOT send authentication tokens, traversal sequences, or modify files.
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


AUTHENTIK_CVES: List[str] = ["CVE-2026-160087", "CVE-2026-160086"]
CVSS_SCORE = 9.4
DEFAULT_PORTS = (443, 9443, 9000, 80, 8080, 8443)


def parse_authentik_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an authentik CalVer version string into (year, minor, patch).
    Examples:
      - '2026.8.6' -> (2026, 8, 6)
      - 'v2026.5.8' -> (2026, 5, 8)
      - '{"version_current": "2026.8.7"}' -> (2026, 8, 7)
      - 'image: ghcr.io/goauthentik/server:2026.5.9' -> (2026, 5, 9)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("version_current", "authentik_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(20\d{2})\.(\d{1,2})\.(\d+)\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
    except Exception:
        pass

    patterns = [
        r'"(?:version_current|authentik_version|version)"\s*:\s*"v?(20\d{2})\.(\d{1,2})\.(\d+)(?:[+\-][0-9A-Za-z._-]+)?"',
        r"(?:goauthentik/(?:server|proxy|ldap|radius)|authentik)[^0-9\r\n]{1,30}v?(20\d{2})\.(\d{1,2})\.(\d+)",
        r"AUTHENTIK_(?:TAG|VERSION)\s*[:=]\s*[\"']?v?(20\d{2})\.(\d{1,2})\.(\d+)[\"']?",
        r"^\s*v?(20\d{2})\.(\d{1,2})\.(\d+)(?:[+\-][0-9A-Za-z._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_authentik_version(year: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate an authentik version tuple against CVE-2026-160087 and CVE-2026-160086.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (year, minor, patch)
    disp = f"{year}.{minor}.{patch}"

    if ver < (2026, 5, 9):
        return (
            True,
            "2026.5.9",
            (
                f"authentik {disp} (< 2026.5.9) is vulnerable to CVE-2026-160087 "
                f"(CVSS v4.0: 9.4, OAuth2 federated JWT auth bypass) and CVE-2026-160086 "
                f"(CVSS v4.0: 9.3, proxy outpost nginx forward-auth bypass); "
                f"upgrade to 2026.5.9 or 2026.8.7+."
            ),
        )

    if ver < (2026, 8, 0):
        return (
            False,
            "2026.5.9",
            f"authentik {disp} is patched (>= 2026.5.9) against CVE-2026-160087 and CVE-2026-160086.",
        )

    if ver < (2026, 8, 7):
        return (
            True,
            "2026.8.7",
            (
                f"authentik {disp} (2026.8.0–2026.8.6) is vulnerable to CVE-2026-160087 "
                f"(CVSS v4.0: 9.4, OAuth2 federated JWT auth bypass) and CVE-2026-160086 "
                f"(CVSS v4.0: 9.3, proxy outpost nginx forward-auth bypass); "
                f"upgrade to 2026.8.7 or later."
            ),
        )

    return (
        False,
        "2026.8.7",
        f"authentik {disp} is patched (>= 2026.8.7) against CVE-2026-160087 and CVE-2026-160086.",
    )


def _extract_authentik_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"outpost\.goauthentik\.io|goauthentik/proxy|forward[-_]?auth|auth_request", content, re.IGNORECASE):
        indicators["proxy_outpost_detected"] = "true"
    if re.search(r"oauth2|oidc|federated|jwt", content, re.IGNORECASE):
        indicators["oauth2_federated_detected"] = "true"
    return indicators


class AuthentikAuditPlugin(BasePlugin):
    name = "authentik_cve_2026_160087_audit"
    description = (
        "Passive version compliance check for authentik OAuth2 federated JWT and proxy "
        "outpost forward-auth authentication bypass (CVE-2026-160087, CVE-2026-160086, CVSS 9.4)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "authentik OAuth2 JWT & Proxy Outpost Auth Bypass Audit (CVE-2026-160087)",
            "description": "Passive version compliance check for authentik OAuth2 federated JWT and proxy outpost forward-auth authentication bypass (CVE-2026-160087, CVE-2026-160086, CVSS 9.4)",
            "severity": "CRITICAL",
            "cve": "CVE-2026-160087, CVE-2026-160086",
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
                if any(tok in str(v).lower() for tok in ("authentik", "http", "https")):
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
            ".env",
            "docker-compose.yml",
            "docker-compose.yaml",
            "Chart.yaml",
            "values.yaml",
            "pyproject.toml",
            "package.json",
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

            indicators.update(_extract_authentik_indicators(content))

            if fname in ("package.json", "pyproject.toml", "Chart.yaml", "values.yaml") and "authentik" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_authentik_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"authentik version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
                if (use_https is True or (use_https is None and port in (443, 8443, 9443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:9443"]
        if use_https is False:
            return [f"http://{host}:9000", f"http://{host}"]
        return [
            f"https://{host}",
            f"https://{host}:9443",
            f"http://{host}:9000",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        authentik_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in (
                "/api/v3/root/config/",
                "/api/v3/admin/version/",
                "/",
                "/if/flow/default-authentication-flow/",
            ):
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
                    for tok in ("authentik", "goauthentik", "version_current", "ak-flow")
                ):
                    authentik_detected = True

                indicators.update(_extract_authentik_indicators(body + "\n" + resp_headers))

                parsed = parse_authentik_version(body)
                if parsed is not None and (
                    authentik_detected or path.startswith("/api/v3/") or "version_current" in body
                ):
                    authentik_detected = True
                    evidence.append(f"Extracted authentik version from passive GET {url}")
                    return parsed, True, True, indicators, evidence

        return None, service_responsive, authentik_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("authentik_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        authentik_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_authentik_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, authentik_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if authentik_detected:
                finding = (
                    "authentik instance detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local deployment manifests via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no authentik version metadata observed."
            else:
                finding = "Could not passively determine authentik version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(AUTHENTIK_CVES),
                "severity": "MEDIUM" if authentik_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade authentik to 2026.5.9, 2026.8.7, or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_authentik_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(AUTHENTIK_CVES),
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade authentik immediately to {fixed} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        res = {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(AUTHENTIK_CVES),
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
        description="authentik OAuth2 JWT & Proxy Outpost Auth Bypass Compliance Audit (CVE-2026-160087 / CVE-2026-160086)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target authentik URL, hostname/IP, or local manifest directory",
    )
    parser.add_argument(
        "--version",
        dest="authentik_version",
        help="Override detected authentik version (e.g. 2026.8.6)",
    )
    parser.add_argument(
        "--port",
        type=int,
        help="Optional HTTP/HTTPS port (default probes 443/9443/9000/80)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local authentik deployment manifest directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.authentik_version:
        opts["authentik_version"] = args.authentik_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(AuthentikAuditPlugin(args.target, opts).run_audit())
