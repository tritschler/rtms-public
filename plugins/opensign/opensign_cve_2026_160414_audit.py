#!/usr/bin/env python3
"""
RTMS Audit Plugin — OpenSign Authentication Bypass Compliance Audit
Target CVE:
  - CVE-2026-160414 (CVSS v4.0: 9.3, Critical):
    OpenSign through 3.3.3 contains an authentication bypass vulnerability that
    allows unauthenticated attackers to log in as contacts via /app/login or the
    loginuser function.

Affected & Patched Versions:
  - OpenSign <= 3.3.3 (< 3.3.4) -> Patched in > 3.3.3 (3.3.4+)

Strictly read-only passive version compliance check via supplied version (`--version`),
local OpenSign deployment/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/`, `/app/login`, `/api/app/version`, `/version`, and
`/manifest.json` (default ports 443, 80, 3000, 8080, 8443).
Does NOT submit authentication requests, brute-force accounts, or modify files.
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


TARGET_CVE = "CVE-2026-160414"
CVSS_SCORE = 9.3
DEFAULT_PORTS = (443, 80, 3000, 8080, 8443)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_VERSION: SemVer = (3, 3, 4, ())
FIXED_VERSION_STR = "3.3.4"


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


def parse_opensign_version(text: str) -> Optional[SemVer]:
    """
    Parse an OpenSign version string from JSON, Docker Compose, package.json, HTML, or CLI input.
    Examples:
      - '3.3.3' -> (3, 3, 3, ())
      - 'v3.3.4' -> (3, 3, 4, ())
      - '{"appVersion": "3.3.2"}' -> (3, 3, 2, ())
      - 'image: opensign/opensign-server:3.3.3' -> (3, 3, 3, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            name_val = str(data.get("name", "")).lower()
            for key in ("opensign_version", "appVersion", "app_version", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or not name_val or "opensign" in name_val or "opensign" in clean.lower()):
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r'"(?:opensign_version|appVersion|app_version)"\s*:\s*"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r"(?:opensignlabs/opensign|opensign/opensign(?:-server|-client)?|opensign)[^0-9\r\n]{1,30}v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"OPENSIGN_(?:TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[\"']?",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_opensign_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate an OpenSign SemVer tuple against CVE-2026-160414 (<= 3.3.3).
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_VERSION) < 0:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"OpenSign {disp} (<= 3.3.3) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, unauthenticated authentication bypass via "
                f"/app/login and loginuser); upgrade OpenSign to > 3.3.3 ({FIXED_VERSION_STR}+)."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"OpenSign {disp} is patched (> 3.3.3 / >= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_opensign_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"/app/login|loginuser", content, re.IGNORECASE):
        indicators["opensign_login_endpoint_detected"] = "true"
    if re.search(r"opensignlabs/opensign|opensign/opensign", content, re.IGNORECASE):
        indicators["opensign_container_detected"] = "true"
    return indicators


class OpenSignAuditPlugin(BasePlugin):
    name = "opensign_cve_2026_160414_audit"
    description = (
        "Passive version compliance check for OpenSign authentication bypass "
        "vulnerability (CVE-2026-160414, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "OpenSign Authentication Bypass Audit (CVE-2026-160414)",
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
                if any(tok in str(v).lower() for tok in ("opensign", "http", "https")):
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
                    content = f.read(262144)
                indicators.update(_extract_opensign_indicators(content))
                if "opensign" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_opensign_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"OpenSign version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "package.json",
            "package-lock.json",
            "docker-compose.yml",
            "docker-compose.yaml",
            ".env",
            "Chart.yaml",
            "values.yaml",
            "sbom.json",
            "inventory.json",
            "inventory.yml",
        )
        for fname in candidate_files:
            fpath = os.path.join(path_str, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(262144)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            indicators.update(_extract_opensign_indicators(content))

            if fname != "VERSION" and "opensign" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_opensign_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"OpenSign version extracted from {fname}: {format_semver(parsed)}"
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
            return [f"https://{host}", f"https://{host}:8443"]
        if use_https is False:
            return [f"http://{host}:3000", f"http://{host}"]
        return [
            f"https://{host}",
            f"http://{host}:3000",
            f"http://{host}:8080",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        opensign_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/app/version", "/version", "/manifest.json", "/app/login", "/"):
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
                if any(tok in low or tok in resp_headers for tok in ("opensign", "opensignlabs")):
                    opensign_detected = True

                indicators.update(_extract_opensign_indicators(body + "\n" + resp_headers))

                if opensign_detected or path in ("/api/app/version", "/version"):
                    parsed = parse_opensign_version(body)
                    if parsed is not None and (opensign_detected or "appVersion" in body or "opensign_version" in body):
                        opensign_detected = True
                        evidence.append(f"Extracted OpenSign version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, opensign_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("opensign_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        opensign_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_opensign_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, opensign_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "OpenSign instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment manifests via `--project-dir`."
                if opensign_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no OpenSign version metadata observed."
                    if service_responsive
                    else "Could not passively determine OpenSign version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if opensign_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade OpenSign to a patched release (> 3.3.3 / {FIXED_VERSION_STR}+).",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_opensign_version(parsed)
        ver_display = format_semver(parsed)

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
                "remediation": f"Upgrade OpenSign immediately beyond 3.3.3 ({fixed}+) and audit contact login activity.",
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
        description="OpenSign Authentication Bypass Compliance Audit (CVE-2026-160414)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target OpenSign URL, hostname/IP, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="opensign_version",
        help="Override detected OpenSign version (e.g. 3.3.3)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local OpenSign deployment directory or manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.opensign_version:
        opts["opensign_version"] = args.opensign_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(OpenSignAuditPlugin(args.target, opts).run_audit())
