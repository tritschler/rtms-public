#!/usr/bin/env python3
"""
RTMS Audit Plugin — Rapid7 Velociraptor Debug Log Ring XSS Compliance Audit
Target CVE:
  - CVE-2026-156984 (CVSS v3.1: 9.6, Critical):
    Rapid7 Velociraptor before 0.77.6 exposes an in-memory log ring via the /debug/
    logs profile restricted to root-org SERVER_ADMIN users. Unauthenticated actors can
    inject unsanitized HTML into the server log ring, triggering Stored XSS when an
    administrator views the /debug/ logs profile.

Affected & Patched Versions:
  - Rapid7 Velociraptor < 0.77.6 -> Patched in 0.77.6+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/app/index.html`, `/api/v1/GetServerMetadata`, `/metrics`, `/version`,
and `/` (default ports 8889, 8000, 8001, 443, 8443, 80, 8080).
Does NOT inject log entries, query `/debug/`, or modify server state.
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


TARGET_CVE = "CVE-2026-156984"
CVSS_SCORE = 9.6
DEFAULT_PORTS = (8889, 8000, 8001, 443, 8443, 80, 8080)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_VERSION: SemVer = (0, 77, 6, ())
FIXED_VERSION_STR = "0.77.6"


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


def parse_velociraptor_version(text: str) -> Optional[SemVer]:
    """
    Parse a Rapid7 Velociraptor version string from server.config.yaml, Docker Compose,
    Prometheus metrics, SBOM JSON, HTTP headers/metadata, or CLI input.
    Examples:
      - '0.77.5' -> (0, 77, 5, ())
      - 'v0.77.6' -> (0, 77, 6, ())
      - 'velociraptor_build_info{version="0.77.4"}' -> (0, 77, 4, ())
      - 'image: ghcr.io/velocidex/velociraptor:v0.77.5' -> (0, 77, 5, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for section in ("components", "packages"):
                items = data.get(section)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        name_val = str(item.get("name", "")).lower()
                        purl_val = str(item.get("purl", "")).lower()
                        if "velociraptor" in name_val or "velocidex" in purl_val:
                            parsed = _parse_semver_str(str(item.get("version", "")))
                            if parsed is not None:
                                return parsed
            for key in ("velociraptor_version", "server_version", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "velociraptor" in clean.lower()):
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"pkg:golang/www\.velocidex\.com/golang/velociraptor@v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"www\.velocidex\.com/golang/velociraptor(?:/v\d+)?\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"velociraptor(?:_build_info)?\{[^}]*version\s*=\s*\"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\"",
        r"(?:ghcr\.io/velocidex/velociraptor|velocidex/velociraptor|velociraptor)\s*[:=@/ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"VELOCIRAPTOR_(?:TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[\"']?",
        r"^\s*version\s*:\s*[\"']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[\"']?\s*$",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            if pat.startswith(r"^\s*version") and "velociraptor" not in clean.lower() and "gui" not in clean.lower():
                continue
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_velociraptor_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate a Rapid7 Velociraptor SemVer tuple against CVE-2026-156984 (< 0.77.6).
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_VERSION) < 0:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"Rapid7 Velociraptor {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, unauthenticated HTML injection into the server log ring "
                f"triggering Stored XSS on the /debug/ logs profile); upgrade Velociraptor to "
                f"{FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"Rapid7 Velociraptor {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_velociraptor_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"/app/index\.html|velocidex|velociraptor", content, re.IGNORECASE):
        indicators["velociraptor_service_detected"] = "true"
    if re.search(r"bind_port\s*:\s*8889|public_url", content, re.IGNORECASE):
        indicators["gui_config_referenced"] = "true"
    return indicators


class VelociraptorAuditPlugin(BasePlugin):
    name = "velociraptor_cve_2026_156984_audit"
    description = (
        "Passive version compliance check for Rapid7 Velociraptor /debug/ log ring "
        "stored XSS vulnerability (CVE-2026-156984, CVSS 9.6)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Rapid7 Velociraptor Debug Log Ring XSS Audit (CVE-2026-156984)",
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
                if any(tok in str(v).lower() for tok in ("velociraptor", "http", "https")):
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
                indicators.update(_extract_velociraptor_indicators(content))
                if (
                    "velociraptor" in content.lower()
                    or "velocidex" in content.lower()
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_ver = parse_velociraptor_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"Velociraptor version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "server.config.yaml",
            "server.config.yml",
            "velociraptor.config.yaml",
            "go.mod",
            "Chart.yaml",
            "values.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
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

            indicators.update(_extract_velociraptor_indicators(content))

            if (
                fname not in ("VERSION", "velociraptor.config.yaml")
                and "velociraptor" not in content.lower()
                and "velocidex" not in content.lower()
                and not (
                    fname in ("server.config.yaml", "server.config.yml")
                    and ("/app/index.html" in content.lower() or "gui:" in content.lower())
                )
            ):
                continue

            if parsed_ver is None:
                parsed = parse_velociraptor_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"Velociraptor version extracted from {fname}: {format_semver(parsed)}"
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
            f"https://{host}:8889",
            f"https://{host}:8000",
            f"http://{host}:8001",
            f"https://{host}",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        velo_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/app/index.html", "/api/v1/GetServerMetadata", "/metrics", "/version", "/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/html,text/plain,*/*",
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
                if "velociraptor" in combined.lower() or "velocidex" in combined.lower():
                    velo_detected = True

                indicators.update(_extract_velociraptor_indicators(combined))

                if velo_detected:
                    parsed = parse_velociraptor_version(body) or parse_velociraptor_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted Velociraptor version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, velo_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("velociraptor_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        velo_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_velociraptor_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, velo_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "Rapid7 Velociraptor instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local manifests via `--project-dir`."
                if velo_detected
                else (
                    "Target endpoint responsive, but no Rapid7 Velociraptor version metadata observed."
                    if service_responsive
                    else "Could not passively determine Rapid7 Velociraptor version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if velo_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade Rapid7 Velociraptor to {FIXED_VERSION_STR}+ and restrict network "
                    "exposure of diagnostic endpoints."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_velociraptor_version(parsed)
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
                "remediation": (
                    f"Upgrade Rapid7 Velociraptor immediately to {fixed} or later; "
                    "temporarily download diagnostic profiles offline via everything.zip if patching is delayed."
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
        description="Rapid7 Velociraptor Debug Log Ring XSS Compliance Audit (CVE-2026-156984)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Velociraptor hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="velociraptor_version",
        help="Override detected Velociraptor version (e.g. 0.77.5)",
    )
    parser.add_argument("--port", type=int, help="Optional Velociraptor GUI/API port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Velociraptor deployment directory or config file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.velociraptor_version:
        opts["velociraptor_version"] = args.velociraptor_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(VelociraptorAuditPlugin(args.target, opts).run_audit())
