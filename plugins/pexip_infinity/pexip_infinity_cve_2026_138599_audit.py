#!/usr/bin/env python3
"""
RTMS Audit Plugin — Pexip Infinity Input Validation RCE Compliance Audit
Target CVE:
  - CVE-2026-138599 (CVSS v3.1: 9.8, Critical):
    Pexip Infinity before 41.2, plus 42.0, is affected by improper input validation
    that allows a remote attacker to execute code remotely as an unprivileged user
    on a Pexip Infinity Conferencing Node.

Affected & Patched Versions:
  - Pexip Infinity < 41.2  -> Patched in 41.2+
  - Pexip Infinity 42.0    -> Patched in 42.1+

Strictly read-only passive version compliance check via supplied version (`--version`),
local Pexip Infinity configuration/manifest inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` inspection of `/api/client/v2/status`,
`/api/admin/status/v1/management_vm/`, `/api/admin/status/v1/worker_vm/`,
`/version`, `/status`, and `/` (default ports 443, 8443, 80).
Does NOT send exploit payloads, execute commands, or modify files.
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


TARGET_CVE = "CVE-2026-138599"
CVSS_SCORE = 9.8
DEFAULT_PORTS = (443, 8443, 80)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_41X: SemVer = (41, 2, 0, ())
BRANCH_42_0: SemVer = (42, 0, 0, ())
FIXED_42X: SemVer = (42, 1, 0, ())


def _parse_version_str(raw: str) -> Optional[SemVer]:
    m = re.match(
        r"^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?(?:\s*\([^)]+\))?$",
        raw.strip(),
    )
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3)) if m.group(3) is not None else 0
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


def parse_pexip_version(text: str) -> Optional[SemVer]:
    """
    Parse a Pexip Infinity version string from JSON status responses, HTTP headers,
    deployment manifests, or CLI input.
    Examples:
      - '41.1' -> (41, 1, 0, ())
      - 'v42.0' -> (42, 0, 0, ())
      - '{"version": "41.1.0 (84512.0.0)"}' -> (41, 1, 0, ())
      - 'Pexip Infinity 42.1' -> (42, 1, 0, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            objects = data.get("objects")
            if isinstance(objects, list):
                for item in objects:
                    if isinstance(item, dict):
                        for key in ("version", "pexip_version", "software_version", "version_id"):
                            val = str(item.get(key, "")).strip()
                            if val:
                                parsed = _parse_version_str(val)
                                if parsed is not None:
                                    return parsed
            for key in ("pexip_version", "software_version", "version_id", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "pexip" in clean.lower() or "conferencing" in clean.lower() or "management" in clean.lower()):
                    parsed = _parse_version_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r'"(?:pexip_version|software_version|version_id|version)"\s*:\s*"v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\s*\([^)]+\))?)"',
        r"(?:Pexip\s+Infinity|Pexip|pexip-infinity)[^0-9\r\n]{1,30}v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)",
        r"PEXIP_(?:INFINITY_)?VERSION\s*[:=]\s*[\"']?v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)[\"']?",
        r"^\s*v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?(?:\s*\([^)]+\))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_version_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_pexip_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate a Pexip Infinity version tuple against CVE-2026-138599 (< 41.2 or 42.0).
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_41X) < 0:
        return (
            True,
            "41.2 / 42.1",
            (
                f"Pexip Infinity {disp} (< 41.2) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, improper input validation enabling unprivileged "
                f"remote code execution on Conferencing Nodes); upgrade to Pexip Infinity 41.2 or 42.1+."
            ),
        )

    if compare_semver(ver, BRANCH_42_0) >= 0 and compare_semver(ver, FIXED_42X) < 0:
        return (
            True,
            "42.1",
            (
                f"Pexip Infinity {disp} (42.0 branch) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, improper input validation enabling unprivileged "
                f"remote code execution on Conferencing Nodes); upgrade to Pexip Infinity 42.1 or later."
            ),
        )

    fixed_str = "42.1" if ver[0] >= 42 else "41.2"
    return (
        False,
        fixed_str,
        f"Pexip Infinity {disp} is patched against {TARGET_CVE}.",
    )


def _extract_pexip_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"conferencing\s*node|worker_vm|/api/client/v2", content, re.IGNORECASE):
        indicators["pexip_conferencing_node_detected"] = "true"
    if re.search(r"management\s*node|management_vm|/api/admin/status/v1", content, re.IGNORECASE):
        indicators["pexip_management_node_detected"] = "true"
    return indicators


class PexipInfinityAuditPlugin(BasePlugin):
    name = "pexip_infinity_cve_2026_138599_audit"
    description = (
        "Passive version compliance check for Pexip Infinity Conferencing Node "
        "remote code execution vulnerability (CVE-2026-138599, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Pexip Infinity RCE Compliance Audit (CVE-2026-138599)",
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
                if any(tok in str(v).lower() for tok in ("pexip", "http", "https")):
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
                indicators.update(_extract_pexip_indicators(content))
                if "pexip" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_pexip_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"Pexip Infinity version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "pexip.conf",
            "inventory.json",
            "inventory.yml",
            "docker-compose.yml",
            "docker-compose.yaml",
            "sbom.json",
            ".env",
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

            indicators.update(_extract_pexip_indicators(content))

            if fname != "VERSION" and "pexip" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_pexip_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"Pexip Infinity version extracted from {fname}: {format_semver(parsed)}"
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
            return [f"http://{host}"]
        return [f"https://{host}", f"https://{host}:8443", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        pexip_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        paths = (
            "/api/client/v2/status",
            "/api/admin/status/v1/management_vm/",
            "/api/admin/status/v1/worker_vm/",
            "/version",
            "/status",
            "/",
        )

        for base in self._build_base_urls(target, port, use_https):
            for path in paths:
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

                combined = body + "\n" + resp_headers
                if "pexip" in combined.lower():
                    pexip_detected = True

                indicators.update(_extract_pexip_indicators(combined))

                for source_label, text_src in (("HTTP header", resp_headers), ("HTTP body", body)):
                    if pexip_detected or "pexip" in text_src.lower():
                        parsed = parse_pexip_version(text_src)
                        if parsed is not None:
                            pexip_detected = True
                            evidence.append(
                                f"Extracted Pexip Infinity version from passive {source_label} at {url}"
                            )
                            return parsed, True, True, indicators, evidence

        return None, service_responsive, pexip_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("pexip_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        pexip_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_pexip_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, pexip_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "Pexip Infinity instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local inventory files via `--project-dir`."
                if pexip_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no Pexip Infinity version metadata observed."
                    if service_responsive
                    else "Could not passively determine Pexip Infinity version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if pexip_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade Pexip Infinity to 41.2+ (41.x branch) or 42.1+ (42.x branch).",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_pexip_version(parsed)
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
                    f"Upgrade Pexip Infinity immediately to {fixed} or later across all "
                    "Management and Conferencing Nodes."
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
        description="Pexip Infinity RCE Compliance Audit (CVE-2026-138599)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Pexip Infinity URL, hostname/IP, or local inventory directory",
    )
    parser.add_argument(
        "--version",
        dest="pexip_version",
        help="Override detected Pexip Infinity version (e.g. 41.1 or 42.0)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Pexip Infinity inventory directory or manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.pexip_version:
        opts["pexip_version"] = args.pexip_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PexipInfinityAuditPlugin(args.target, opts).run_audit())
