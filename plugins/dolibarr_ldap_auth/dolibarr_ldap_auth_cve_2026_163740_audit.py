#!/usr/bin/env python3
"""
RTMS Audit Plugin — Dolibarr ERP CRM LDAP Empty-Password Auth Bypass Audit
Target CVE:
  - CVE-2026-163740 (CVSS v4.0: 9.3, Critical):
    Dolibarr ERP CRM 8.0.0 through 24.0.4 contains an authentication bypass
    vulnerability in check_user_password_ldap() that allows unauthenticated
    attackers to log in by submitting an empty password against directories
    treating empty-password binds as unauthenticated success (via WebDAV, SOAP,
    or OpenID-enabled logins).

Affected & Patched Versions:
  - Dolibarr ERP CRM 8.0.0 through 24.0.4 -> Patched in 24.0.5

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/configuration inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/`, `/index.php`, and `/htdocs/index.php`
(default ports 443, 80, 8080, 8443).
Does NOT submit login credentials, LDAP binds, or WebDAV/SOAP/OpenID requests.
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


TARGET_CVE = "CVE-2026-163740"
CVSS_SCORE = 9.3
MIN_AFFECTED = (8, 0, 0)
FIXED_VERSION = (24, 0, 5)
FIXED_VERSION_STR = "24.0.5"
DEFAULT_PORTS = (443, 80, 8080, 8443)


def parse_dolibarr_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Dolibarr ERP CRM version string into (major, minor, patch).
    Examples:
      - '24.0.4' -> (24, 0, 4)
      - '<meta name="generator" content="Dolibarr 24.0.4 (https://www.dolibarr.org)">' -> (24, 0, 4)
      - "define('DOL_VERSION', '24.0.4');" -> (24, 0, 4)
      - 'style.css.php?version=24.0.5' -> (24, 0, 5)
    """
    if not text:
        return None

    clean = text.strip()
    low = clean.lower()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("dolibarr_version", "appVersion", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "dolibarr" in low):
                    m_json = re.search(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3) or 0),
                        )
    except Exception:
        pass

    patterns = [
        r"define\s*\(\s*['\"]DOL_VERSION['\"]\s*,\s*['\"]v?(\d+)\.(\d+)(?:\.(\d+))?",
        r'content\s*=\s*["\']Dolibarr\s+v?(\d+)\.(\d+)(?:\.(\d+))?',
        r"(?:dolibarr/dolibarr|dolibarr(?:\s+ERP(?:/|\s+)CRM)?)[^0-9\r\n]{1,30}v?(\d+)\.(\d+)(?:\.(\d+))?\b",
        r"(?:css\.php|js\.php)[^\"'>\s]*[?&]version=(\d+)\.(\d+)(?:\.(\d+))?",
        r"DOLIBARR_(?:IMAGE_TAG|TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+)\.(\d+)(?:\.(\d+))?[\"']?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def evaluate_dolibarr_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, str, str]:
    """
    Evaluate a Dolibarr version tuple against CVE-2026-163740.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < MIN_AFFECTED:
        return (
            False,
            FIXED_VERSION_STR,
            f"Dolibarr {disp} is below 8.0.0 and is outside the CVE-2026-163740 range.",
        )

    if ver < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"Dolibarr ERP CRM {disp} (8.0.0 <= v <= 24.0.4) is vulnerable to "
                f"{TARGET_CVE} (CVSS v4.0: {CVSS_SCORE}, empty-password LDAP authentication "
                f"bypass in check_user_password_ldap()); upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"Dolibarr ERP CRM {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_dolibarr_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("dolibarr", "dol_version", "dolsessid_")):
        indicators["dolibarr_detected"] = "true"
    if re.search(
        r"(?:\$dolibarr_main_authentication[^;\r\n]*ldap|ldap_server|check_user_password_ldap)",
        content,
        re.IGNORECASE,
    ):
        indicators["ldap_auth_referenced"] = "true"
    return indicators


class DolibarrLdapAuthComplianceAuditPlugin(BasePlugin):
    name = "dolibarr_ldap_auth_cve_2026_163740_audit"
    description = (
        "Passive version compliance check for Dolibarr ERP CRM empty-password LDAP "
        "authentication bypass vulnerability (CVE-2026-163740, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Dolibarr ERP CRM LDAP Authentication Bypass Audit (CVE-2026-163740)",
            "description": (
                "Passive version compliance check for Dolibarr ERP CRM "
                "check_user_password_ldap() empty-password authentication bypass."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-163740",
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
                if any(tok in str(v).lower() for tok in ("dolibarr", "php", "http", "https")):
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
                indicators.update(_extract_dolibarr_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("dolibarr", "dol_version"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_dolibarr_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"Dolibarr version extracted from {os.path.basename(path_str)}: "
                            f"{parsed_ver[0]}.{parsed_ver[1]}.{parsed_ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            os.path.join("htdocs", "filefunc.inc.php"),
            "filefunc.inc.php",
            os.path.join("htdocs", "version.inc.php"),
            os.path.join("htdocs", "conf", "conf.php"),
            os.path.join("conf", "conf.php"),
            "VERSION",
            "composer.json",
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

            indicators.update(_extract_dolibarr_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("dolibarr", "dol_version")
            ):
                continue

            if parsed_ver is None:
                parsed = parse_dolibarr_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"Dolibarr version extracted from {fname}: "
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
                if (use_https is False or (use_https is None and port in (80, 8080)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"http://{host}",
            f"https://{host}:8443",
            f"http://{host}:8080",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        dolibarr_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/index.php", "/htdocs/index.php"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "text/html,application/xhtml+xml,*/*",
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
                if any(tok in low for tok in ("dolibarr", "dolsessid_")):
                    dolibarr_detected = True

                indicators.update(_extract_dolibarr_indicators(combined))

                if dolibarr_detected:
                    parsed = parse_dolibarr_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted Dolibarr version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, dolibarr_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("dolibarr_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        dolibarr_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_dolibarr_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, dolibarr_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "Dolibarr ERP CRM instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if dolibarr_detected
                else (
                    "Target endpoint responsive, but no Dolibarr version metadata observed."
                    if service_responsive
                    else "Could not passively determine Dolibarr ERP CRM version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if dolibarr_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade Dolibarr ERP CRM to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_dolibarr_version(*parsed)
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
                    f"Upgrade Dolibarr ERP CRM immediately to {fixed} or later and ensure "
                    f"LDAP directories disallow anonymous/empty-password binds."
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
        description="Dolibarr ERP CRM LDAP Authentication Bypass Audit (CVE-2026-163740)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Dolibarr hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="dolibarr_version",
        help="Override detected Dolibarr version (e.g. 24.0.4)",
    )
    parser.add_argument("--port", type=int, help="Optional Dolibarr HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Dolibarr deployment directory or filefunc.inc.php file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.dolibarr_version:
        opts["dolibarr_version"] = args.dolibarr_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(DolibarrLdapAuthComplianceAuditPlugin(args.target, opts).run_audit())
