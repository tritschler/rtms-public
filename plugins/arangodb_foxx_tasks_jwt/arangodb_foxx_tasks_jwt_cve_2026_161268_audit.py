#!/usr/bin/env python3
"""
RTMS Audit Plugin — ArangoDB Foxx, Tasks & JWT Security Compliance Audit
Target CVEs:
  - CVE-2026-161268 (CVSS v3.1: 9.9, Critical):
    ArangoDB prior to 3.12.12 lacks an authorization check in Foxx management actions
    under /_admin/foxx/ for running service JavaScript in the unrestricted internal context.
  - CVE-2026-161281 (CVSS v3.1: 9.9, Critical):
    ArangoDB prior to 3.12.11 accepts a client-controlled isSystem flag on POST /_api/tasks
    and selects the unrestricted internal JavaScript context without verifying an internal caller.
  - CVE-2026-161273 (CVSS v3.1: 9.9, Critical):
    ArangoDB prior to 3.12.9 self-hosted deployments without explicit JS security allowlists
    permit server-side JavaScript / UDFs to access host files, environment variables, and outbound network.
  - CVE-2026-161262 (CVSS v3.1: 9.9, Critical):
    ArangoDB 3.12.0 before 3.12.10 (and EOL 3.10 / 3.11 lines) assigns an internal superuser
    context before authorization on /_admin/aardvark/ routes.
  - CVE-2026-161269 (CVSS v3.1: 9.8, Critical):
    ArangoDB 3.12.8 before 3.12.11 ES256 JWT folder mode trusts the token algorithm header
    and can use an EC public-key PEM as an HS256 HMAC key.

Affected & Patched Versions:
  - ArangoDB < 3.12.12 (including 3.10.x / 3.11.x EOL) -> Patched in 3.12.12+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/_api/version`, `/_api/version?details=true`, `/_db/_system/_api/version`,
and `/` (default ports 8529, 8530, 443, 8443, 80, 8080).
Does NOT execute Foxx actions, tasks, AQL queries, or modify server state.
"""

import argparse
import json
import os
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple, Union

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


TARGET_CVES: List[str] = [
    "CVE-2026-161268",
    "CVE-2026-161281",
    "CVE-2026-161273",
    "CVE-2026-161262",
    "CVE-2026-161269",
]
CVSS_SCORE = 9.9
DEFAULT_PORTS = (8529, 8530, 443, 8443, 80, 8080)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_FOXX_VERSION: SemVer = (3, 12, 12, ())
FIXED_TASKS_JWT_VERSION: SemVer = (3, 12, 11, ())
FIXED_AARDVARK_VERSION: SemVer = (3, 12, 10, ())
FIXED_UDF_VERSION: SemVer = (3, 12, 9, ())
MIN_312_VERSION: SemVer = (3, 12, 0, ())
MIN_JWT_312_VERSION: SemVer = (3, 12, 8, ())
MIN_310_VERSION: SemVer = (3, 10, 0, ())
FIXED_VERSION_STR = "3.12.12"


def _parse_semver_str(raw: str) -> Optional[SemVer]:
    m = re.match(
        r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$",
        raw.strip(),
    )
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    if not pre_raw:
        return (major, minor, patch, ())
    pre_parts: List[Union[int, str]] = []
    for ident in pre_raw.split("."):
        pre_parts.append(int(ident) if ident.isdigit() else ident.lower())
    return (major, minor, patch, tuple(pre_parts))


def format_semver(ver: SemVer) -> str:
    base = f"{ver[0]}.{ver[1]}.{ver[2]}"
    if not ver[3]:
        return base
    return f"{base}-{'.'.join(str(p) for p in ver[3])}"


def compare_semver(a: SemVer, b: SemVer) -> int:
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    pre_a, pre_b = a[3], b[3]
    if not pre_a and not pre_b:
        return 0
    if not pre_a:
        return 1
    if not pre_b:
        return -1
    for part_a, part_b in zip(pre_a, pre_b):
        if part_a == part_b:
            continue
        is_int_a = isinstance(part_a, int)
        is_int_b = isinstance(part_b, int)
        if is_int_a and is_int_b:
            return -1 if part_a < part_b else 1
        if is_int_a != is_int_b:
            return -1 if is_int_a else 1
        return -1 if str(part_a) < str(part_b) else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


def parse_arangodb_version(text: str) -> Optional[SemVer]:
    """
    Parse an ArangoDB version string from `/_api/version` JSON, HTTP headers,
    Docker Compose, Helm Chart, CycloneDX/SPDX SBOM, or CLI input.
    Examples:
      - '3.12.11' -> (3, 12, 11, ())
      - '{"server":"arango","version":"3.12.10"}' -> (3, 12, 10, ())
      - 'image: arangodb/arangodb:3.12.8' -> (3, 12, 8, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            server_name = str(data.get("server", "")).lower()
            if server_name == "arango" or "arangodb" in clean.lower():
                val = str(data.get("version", "")).strip()
                if val:
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
            for section in ("components", "packages"):
                items = data.get(section)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        name_val = str(item.get("name", "")).lower()
                        purl_val = str(item.get("purl", "")).lower()
                        if "arangodb" in name_val or "arangodb" in purl_val:
                            parsed = _parse_semver_str(str(item.get("version", "")))
                            if parsed is not None:
                                return parsed
    except Exception:
        pass

    patterns = [
        r"arangodb(?:/arangodb)?\s*[:=@/ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"arangodb_?version\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[\"']?",
        r"\"server\"\s*:\s*\"arango\"[^\}]{0,120}\"version\"\s*:\s*\"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\"",
        r"\"version\"\s*:\s*\"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\"[^\}]{0,120}\"server\"\s*:\s*\"arango\"",
        r"ArangoDB[^0-9\r\n]{1,30}v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_arangodb_version(
    ver: SemVer,
) -> Tuple[bool, List[str], str, float, str]:
    """
    Evaluate an ArangoDB SemVer tuple against CVE-2026-161268, CVE-2026-161281,
    CVE-2026-161273, CVE-2026-161262, and CVE-2026-161269.
    Returns (is_vulnerable, matching_cves, fixed_version, max_cvss, reason).
    """
    disp = format_semver(ver)
    matched: List[str] = []
    max_cvss = 0.0

    # CVE-2026-161268 (CVSS 9.9): Prior to 3.12.12
    if compare_semver(ver, FIXED_FOXX_VERSION) < 0:
        matched.append("CVE-2026-161268")
        max_cvss = max(max_cvss, 9.9)

    # CVE-2026-161281 (CVSS 9.9): Prior to 3.12.11
    if compare_semver(ver, FIXED_TASKS_JWT_VERSION) < 0:
        matched.append("CVE-2026-161281")
        max_cvss = max(max_cvss, 9.9)

    # CVE-2026-161273 (CVSS 9.9): Prior to 3.12.9
    if compare_semver(ver, FIXED_UDF_VERSION) < 0:
        matched.append("CVE-2026-161273")
        max_cvss = max(max_cvss, 9.9)

    # CVE-2026-161262 (CVSS 9.9): 3.12.0 before 3.12.10, plus EOL 3.10 and 3.11 lines
    if (
        compare_semver(ver, MIN_310_VERSION) >= 0
        and compare_semver(ver, FIXED_AARDVARK_VERSION) < 0
    ):
        matched.append("CVE-2026-161262")
        max_cvss = max(max_cvss, 9.9)

    # CVE-2026-161269 (CVSS 9.8): 3.12.8 before 3.12.11 (plus 4.0 pre-release/dev)
    if (
        compare_semver(ver, MIN_JWT_312_VERSION) >= 0
        and compare_semver(ver, FIXED_TASKS_JWT_VERSION) < 0
    ) or (ver[0] == 4 and ver[1] == 0 and bool(ver[3])):
        matched.append("CVE-2026-161269")
        max_cvss = max(max_cvss, 9.8)

    if matched:
        return (
            True,
            matched,
            FIXED_VERSION_STR,
            max_cvss,
            (
                f"ArangoDB {disp} is vulnerable to {', '.join(matched)} "
                f"(Foxx / Tasks / UDF / Aardvark / JWT authorization and isolation flaws; "
                f"upgrade ArangoDB to {FIXED_VERSION_STR} or later)."
            ),
        )

    return (
        False,
        [],
        FIXED_VERSION_STR,
        0.0,
        f"ArangoDB {disp} is patched (>= {FIXED_VERSION_STR}) against {', '.join(TARGET_CVES)}.",
    )


def _extract_arangodb_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"foxx", content, re.IGNORECASE):
        indicators["foxx_referenced"] = "true"
    if re.search(r"jwt|es256", content, re.IGNORECASE) and "arango" in content.lower():
        indicators["jwt_config_referenced"] = "true"
    return indicators


class ArangoDBFoxxTasksJwtAuditPlugin(BasePlugin):
    name = "arangodb_foxx_tasks_jwt_cve_2026_161268_audit"
    description = (
        "Passive version compliance check for ArangoDB Foxx, Tasks, UDF, Aardvark, "
        "and JWT critical flaws (CVE-2026-161268 / CVE-2026-161281 / CVE-2026-161273 / "
        "CVE-2026-161262 / CVE-2026-161269, CVSS 9.9)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "ArangoDB Foxx, Tasks & JWT Security Compliance Audit (CVE-2026-161268)",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(TARGET_CVES),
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
                if any(tok in str(v).lower() for tok in ("arango", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
    ) -> Tuple[Optional[SemVer], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[SemVer] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_arangodb_indicators(content))
                if "arango" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_arangodb_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"ArangoDB version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "arangod.conf",
            "docker-compose.yml",
            "docker-compose.yaml",
            "Chart.yaml",
            "values.yaml",
            "sbom.json",
            "bom.json",
            "cyclonedx.json",
            "spdx.json",
            ".env",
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

            indicators.update(_extract_arangodb_indicators(content))
            if fname != "VERSION" and "arango" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_arangodb_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"ArangoDB version extracted from {fname}: {format_semver(parsed)}"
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
                if (use_https is True or (use_https is None and port in (443, 8443, 8530)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"http://{host}:8529",
            f"https://{host}:8529",
            f"https://{host}:8530",
            f"https://{host}",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        arango_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/_api/version", "/_api/version?details=true", "/_db/_system/_api/version", "/"):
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
                if "arango" in combined.lower():
                    arango_detected = True

                indicators.update(_extract_arangodb_indicators(combined))

                if arango_detected:
                    parsed = parse_arangodb_version(body) or parse_arangodb_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted ArangoDB version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, arango_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("arangodb_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        arango_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_arangodb_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, arango_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "ArangoDB instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local manifests via `--project-dir`."
                if arango_detected
                else (
                    "Target endpoint responsive, but no ArangoDB version metadata observed."
                    if service_responsive
                    else "Could not passively determine ArangoDB version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if arango_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade ArangoDB to {FIXED_VERSION_STR}+ and configure strict "
                    "server-side JavaScript allowlists and authentication controls."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, matched_cves, fixed, max_cvss, reason = evaluate_arangodb_version(parsed)
        ver_display = format_semver(parsed)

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
                    f"Upgrade ArangoDB immediately to {fixed} or later (3.10/3.11 are EOL "
                    "and require migration to 3.12.12+)."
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
            "cve": list(TARGET_CVES),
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
        description="ArangoDB Foxx, Tasks & JWT Security Compliance Audit (CVE-2026-161268)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target ArangoDB hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="arangodb_version",
        help="Override detected ArangoDB version (e.g. 3.12.11)",
    )
    parser.add_argument("--port", type=int, help="Optional ArangoDB HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local ArangoDB deployment directory or manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.arangodb_version:
        opts["arangodb_version"] = args.arangodb_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ArangoDBFoxxTasksJwtAuditPlugin(args.target, opts).run_audit())
