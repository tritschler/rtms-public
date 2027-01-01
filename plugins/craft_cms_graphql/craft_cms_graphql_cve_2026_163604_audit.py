#!/usr/bin/env python3
"""
RTMS Audit Plugin — Craft CMS GraphQL RelationArgumentHandler Compliance Audit
Target CVE:
  - CVE-2026-163604 (CVSS v4.0: 9.3, Critical):
    In Craft CMS 5.x (<= 5.12.8) and 6.0.0-beta.x (<= 6.0.0-beta.6),
    RelationArgumentHandler::getIds() passes GraphQL criteria for relatedTo*
    arguments to element type resolvers without rejecting undefined fields when
    Dev Mode is disabled, exposing SQL query methods and object configuration
    via /actions/graphql/api.

Affected & Patched Versions:
  - Craft CMS 5.0.0 (incl. 5.0.0-beta.x) to < 5.12.9 -> Patched in 5.12.9
  - Craft CMS 6.0.0-alpha.x / 6.0.0-beta.1 to < 6.0.0-beta.7 -> Patched in 6.0.0-beta.7

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/`, `/admin/login`, and `/index.php?p=admin/login`
(default ports 443, 80, 8080, 8443, 8000, 3000).
Does NOT send GraphQL queries, POST requests, or exploit payloads.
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


TARGET_CVE = "CVE-2026-163604"
CVSS_SCORE = 9.3
FIXED_V5 = (5, 12, 9)
FIXED_V6_BETA = 7
PATCHED_SUMMARY = "5.12.9 / 6.0.0-beta.7"
DEFAULT_PORTS = (443, 80, 8080, 8443, 8000, 3000)


def parse_craft_cms_version(text: str) -> Optional[Tuple[int, int, int, str]]:
    """
    Parse a Craft CMS version string into (major, minor, patch, prerelease).
    Examples:
      - '5.12.8' -> (5, 12, 8, '')
      - '6.0.0-beta.6' -> (6, 0, 0, 'beta.6')
      - 'X-Powered-By: Craft CMS 5.12.8' -> (5, 12, 8, '')
      - '<meta name="generator" content="Craft CMS 5.12.9">' -> (5, 12, 9, '')
    """
    if not text:
        return None

    clean = text.strip()
    low = clean.lower()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            packages = data.get("packages")
            if isinstance(packages, list):
                for pkg in packages:
                    if isinstance(pkg, dict) and pkg.get("name") == "craftcms/cms":
                        ver = str(pkg.get("version", "")).strip()
                        m_pkg = re.match(
                            r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?$", ver
                        )
                        if m_pkg:
                            return (
                                int(m_pkg.group(1)),
                                int(m_pkg.group(2)),
                                int(m_pkg.group(3)),
                                (m_pkg.group(4) or "").lower(),
                            )
            for key in ("craft_version", "craftVersion", "systemVersion", "version"):
                val = str(data.get(key, "")).strip()
                if val and (
                    key != "version"
                    or any(tok in low for tok in ("craftcms", "craft cms", "craft_version"))
                ):
                    m_json = re.search(
                        r"\bv?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?\b", val
                    )
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                            (m_json.group(4) or "").lower(),
                        )
    except Exception:
        pass

    patterns = [
        r'"name"\s*:\s*"craftcms/cms"\s*,\s*"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?"',
        r'"craftcms/cms"\s*:\s*"[~^=<> ]*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?"',
        r"Craft\s*CMS[/\s:v]+(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?",
        r"CRAFT_(?:CMS_)?VERSION\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?[\"']?",
        r'"(?:craftVersion|systemVersion|craft_version|version)"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?"',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.]+))?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        if idx == 4 and not any(tok in low for tok in ("craftcms", "craft cms", "craftversion")):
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


def format_craft_cms_version(
    major: int, minor: int, patch: int, prerelease: str = ""
) -> str:
    base = f"{major}.{minor}.{patch}"
    return f"{base}-{prerelease}" if prerelease else base


def evaluate_craft_cms_version(
    major: int, minor: int, patch: int, prerelease: str = ""
) -> Tuple[bool, str, str]:
    """
    Evaluate a Craft CMS version against CVE-2026-163604.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    pre = (prerelease or "").lower()
    disp = format_craft_cms_version(major, minor, patch, pre)

    if major < 5:
        return (
            False,
            PATCHED_SUMMARY,
            f"Craft CMS {disp} is below 5.x and is outside the CVE-2026-163604 affected branches.",
        )

    if major == 5:
        if ver < FIXED_V5 or (ver == FIXED_V5 and bool(pre)):
            return (
                True,
                "5.12.9",
                (
                    f"Craft CMS {disp} (< 5.12.9) is vulnerable to {TARGET_CVE} "
                    f"(CVSS v4.0: {CVSS_SCORE}, unvalidated GraphQL relatedTo* criteria in "
                    f"RelationArgumentHandler::getIds()); upgrade to 5.12.9 or later."
                ),
            )
        return (
            False,
            "5.12.9",
            f"Craft CMS {disp} is patched (>= 5.12.9) against {TARGET_CVE}.",
        )

    if ver == (6, 0, 0):
        if not pre:
            return (
                False,
                "6.0.0-beta.7",
                f"Craft CMS {disp} (6.0.0 GA) is patched against {TARGET_CVE}.",
            )
        m_beta = re.match(r"^beta\.(\d+)$", pre)
        if m_beta:
            beta_num = int(m_beta.group(1))
            if beta_num < FIXED_V6_BETA:
                return (
                    True,
                    "6.0.0-beta.7",
                    (
                        f"Craft CMS {disp} (< 6.0.0-beta.7) is vulnerable to {TARGET_CVE} "
                        f"(CVSS v4.0: {CVSS_SCORE}, unvalidated GraphQL relatedTo* criteria); "
                        f"upgrade to 6.0.0-beta.7 or later."
                    ),
                )
            return (
                False,
                "6.0.0-beta.7",
                f"Craft CMS {disp} is patched (>= 6.0.0-beta.7) against {TARGET_CVE}.",
            )
        if pre.startswith("alpha"):
            return (
                True,
                "6.0.0-beta.7",
                (
                    f"Craft CMS {disp} (6.0.0 pre-beta.7) is vulnerable to {TARGET_CVE}; "
                    f"upgrade to 6.0.0-beta.7 or later."
                ),
            )
        return (
            False,
            "6.0.0-beta.7",
            f"Craft CMS {disp} (>= 6.0.0-beta.7) is not affected by {TARGET_CVE}.",
        )

    return (
        False,
        PATCHED_SUMMARY,
        f"Craft CMS {disp} is patched (>= {PATCHED_SUMMARY}) against {TARGET_CVE}.",
    )


def _extract_craft_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    low = content.lower()
    if any(tok in low for tok in ("craftcms", "craft cms", "craft-session", "craft_csrf_token")):
        indicators["craft_cms_detected"] = "true"
    if re.search(
        r"(?:['\"]devMode['\"]\s*=>\s*false|CRAFT_DEV_MODE\s*=\s*(?:false|0))",
        content,
        re.IGNORECASE,
    ):
        indicators["dev_mode_disabled"] = "true"
    if any(tok in low for tok in ("/actions/graphql/api", "enablegql")):
        indicators["graphql_referenced"] = "true"
    return indicators


class CraftCmsGraphQLComplianceAuditPlugin(BasePlugin):
    name = "craft_cms_graphql_cve_2026_163604_audit"
    description = (
        "Passive version compliance check for Craft CMS GraphQL RelationArgumentHandler "
        "query/RCE vulnerability (CVE-2026-163604, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Craft CMS GraphQL RelationArgumentHandler Audit (CVE-2026-163604)",
            "description": (
                "Passive version compliance check for Craft CMS GraphQL relatedTo* "
                "criteria validation flaw."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-163604",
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
                if any(tok in str(v).lower() for tok in ("craft", "php", "http", "https")):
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
                    content = f.read(2097152)
                indicators.update(_extract_craft_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("craftcms", "craft cms"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_craft_cms_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"Craft CMS version extracted from {os.path.basename(path_str)}: "
                            f"{format_craft_cms_version(*parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "composer.lock",
            "composer.json",
            "VERSION",
            os.path.join("config", "general.php"),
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
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            indicators.update(_extract_craft_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("craftcms", "craft cms")
            ):
                continue

            if parsed_ver is None:
                parsed = parse_craft_cms_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"Craft CMS version extracted from {fname}: "
                        f"{format_craft_cms_version(*parsed)}"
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
                if (use_https is False or (use_https is None and port in (80, 8000, 8080, 3000)))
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
    ) -> Tuple[Optional[Tuple[int, int, int, str]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        craft_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/admin/login", "/index.php?p=admin/login"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "text/html,application/json,*/*",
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
                    for tok in (
                        "craft cms",
                        "craftcms",
                        "craftsessionid",
                        "craft_csrf_token",
                        "x-powered-by: craft",
                    )
                ):
                    craft_detected = True

                indicators.update(_extract_craft_indicators(combined))

                if craft_detected:
                    parsed = parse_craft_cms_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted Craft CMS version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, craft_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("craft_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        craft_detected = False
        parsed: Optional[Tuple[int, int, int, str]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_craft_cms_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, craft_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "Craft CMS instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if craft_detected
                else (
                    "Target endpoint responsive, but no Craft CMS version metadata observed."
                    if service_responsive
                    else "Could not passively determine Craft CMS version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if craft_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade Craft CMS to {PATCHED_SUMMARY} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_craft_cms_version(*parsed)
        ver_display = format_craft_cms_version(*parsed)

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
                    f"Upgrade Craft CMS immediately to {fixed} or later to enforce "
                    f"GraphQL field and criteria validation in RelationArgumentHandler."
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
        description="Craft CMS GraphQL RelationArgumentHandler Audit (CVE-2026-163604)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Craft CMS hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="craft_version",
        help="Override detected Craft CMS version (e.g. 5.12.8 or 6.0.0-beta.6)",
    )
    parser.add_argument("--port", type=int, help="Optional Craft CMS HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Craft CMS deployment directory or composer.lock file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.craft_version:
        opts["craft_version"] = args.craft_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(CraftCmsGraphQLComplianceAuditPlugin(args.target, opts).run_audit())
