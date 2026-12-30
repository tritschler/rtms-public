#!/usr/bin/env python3
"""
RTMS Audit Plugin — TP-Link Omada Controller Cluster Reflection RCE Compliance Audit
Target CVE:
  - CVE-2026-126502 (CVSS v4.0: 9.3, Critical):
    TP-Link Omada Controller contains an arbitrary code execution vulnerability in its
    internal cluster-coordination service due to insufficient validation of class and
    method names during reflective method invocation.

Affected & Patched Versions:
  - Omada Software Controller (Windows): < 6.3.0.111 -> Patched in 6.3.0.111+
  - Omada Software Controller (Linux):   < 6.4.0.53  -> Patched in 6.4.0.53+
  - Omada Hardware Controller OC220 V1:  < 1.8.12    -> Patched in 1.8.12 (Build 20261212)+
  - Omada Hardware Controller OC220 V2:  < 2.7.12    -> Patched in 2.7.12 (Build 20261212)+
  - Omada Hardware Controller OC300:     < 1.37.12   -> Patched in 1.37.12 (Build 20261212)+
  - Omada Hardware Controller OC400:     < 1.15.12   -> Patched in 1.15.12 (Build 20261212)+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/api/info`, `/api/v2/loginStatus`, `/login`, and `/`
(default ports 8043, 8088, 443, 8443, 80).
Does NOT interact with internal cluster-coordination ports or modify controller state.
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


TARGET_CVE = "CVE-2026-126502"
CVSS_SCORE = 9.3
DEFAULT_PORTS = (8043, 8088, 443, 8443, 80)

FIXED_WINDOWS: Tuple[int, int, int, int] = (6, 3, 0, 111)
FIXED_LINUX: Tuple[int, int, int, int] = (6, 4, 0, 53)
FIXED_OC220_V1: Tuple[int, int, int, int] = (1, 8, 12, 0)
FIXED_OC220_V2: Tuple[int, int, int, int] = (2, 7, 12, 0)
FIXED_OC300: Tuple[int, int, int, int] = (1, 37, 12, 0)
FIXED_OC400: Tuple[int, int, int, int] = (1, 15, 12, 0)

FIXED_DISPLAY: Dict[str, str] = {
    "windows": "6.3.0.111",
    "linux": "6.4.0.53",
    "oc220v1": "1.8.12",
    "oc220v2": "2.7.12",
    "oc300": "1.37.12",
    "oc400": "1.15.12",
    "software": "6.4.0.53 (Linux) / 6.3.0.111 (Windows)",
}


def _parse_ver_quad(raw: str) -> Optional[Tuple[int, int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", raw.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))


def _format_ver(ver: Tuple[int, int, int, int], platform: str) -> str:
    if platform in ("oc220v1", "oc220v2", "oc300", "oc400") and ver[3] == 0:
        return f"{ver[0]}.{ver[1]}.{ver[2]}"
    return f"{ver[0]}.{ver[1]}.{ver[2]}.{ver[3]}"


def _normalize_platform(raw: str) -> str:
    low = (raw or "").strip().lower()
    if not low:
        return ""
    if "oc400" in low:
        return "oc400"
    if "oc300" in low:
        return "oc300"
    if "oc220" in low and ("v2" in low or "2.0" in low):
        return "oc220v2"
    if "oc220" in low:
        return "oc220v1"
    if "windows" in low or "win32" in low or "win64" in low:
        return "windows"
    if "linux" in low or "ubuntu" in low or "debian" in low or "docker" in low:
        return "linux"
    if "software" in low:
        return "software"
    return ""


def parse_omada_version(
    text: str, platform_hint: str = ""
) -> Optional[Tuple[str, Tuple[int, int, int, int]]]:
    """
    Parse a TP-Link Omada Controller version string into (platform, (major, minor, patch, build)).
    Platforms: 'linux', 'windows', 'oc220v1', 'oc220v2', 'oc300', 'oc400', 'software'.
    Examples:
      - '6.4.0.52' -> ('software', (6, 4, 0, 52))
      - 'Omada Software Controller Linux 6.4.0.53' -> ('linux', (6, 4, 0, 53))
      - 'OC300 1.37.11' -> ('oc300', (1, 37, 11, 0))
    """
    if not text:
        return None

    clean = text.strip()
    detected_platform = _normalize_platform(platform_hint) if platform_hint else ""
    if not detected_platform:
        detected_platform = _normalize_platform(clean)

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            # Support Omada /api/info payload structure {"result": {"controllerVer": ...}}
            containers = [data]
            if isinstance(data.get("result"), dict):
                containers.insert(0, data["result"])
            for container in containers:
                meta_blob = " ".join(
                    str(container.get(k, ""))
                    for k in ("model", "platform", "os", "controllerType", "type", "name")
                )
                if not detected_platform and meta_blob.strip():
                    detected_platform = _normalize_platform(meta_blob)
                for key in (
                    "omada_version",
                    "controllerVer",
                    "firmwareVersion",
                    "controller_version",
                    "version",
                ):
                    val = str(container.get(key, "")).strip()
                    if val and (
                        key != "version"
                        or "omada" in clean.lower()
                        or "tp-link" in clean.lower()
                        or "tplink" in clean.lower()
                        or "controllerver" in clean.lower()
                    ):
                        vt = _parse_ver_quad(val)
                        if vt:
                            plat = detected_platform or (
                                "oc220v2"
                                if vt[0] == 2
                                else ("software" if vt[0] >= 3 else "oc300")
                            )
                            return (plat, vt)
    except Exception:
        pass

    patterns = [
        r"(?:omada|tp-?link|oc220\s*v?2|oc220\s*v?1|oc300|oc400)[^\n]{0,60}?(?:ver(?:sion)?|fw|controllerver)?[^\n0-9]{0,15}v?(\d+\.\d+\.\d+(?:\.\d+)?)",
        r"omada_?version\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+(?:\.\d+)?)",
        r'["\'](?:omada_?version|controllerVer|firmwareVersion|version)["\']\s*:\s*["\']v?(\d+\.\d+\.\d+(?:\.\d+)?)',
        r"^\s*v?(\d+\.\d+\.\d+(?:\.\d+)?)(?:[-_+ ][0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            vt = _parse_ver_quad(m.group(1))
            if vt:
                plat = detected_platform or (
                    "oc220v2" if vt[0] == 2 else ("software" if vt[0] >= 3 else "software")
                )
                return (plat, vt)

    return None


def evaluate_omada_version(
    version: Tuple[int, int, int, int], platform: str = "software"
) -> Tuple[bool, str, str]:
    """
    Evaluate a TP-Link Omada Controller version tuple against CVE-2026-126502.
    Returns (is_vulnerable, fixed_version, reason).
    """
    norm_plat = _normalize_platform(platform) or "software"
    ver_str = _format_ver(version, norm_plat)

    thresholds = {
        "windows": (FIXED_WINDOWS, "Omada Software Controller (Windows)"),
        "linux": (FIXED_LINUX, "Omada Software Controller (Linux)"),
        "oc220v1": (FIXED_OC220_V1, "Omada Hardware Controller OC220 V1"),
        "oc220v2": (FIXED_OC220_V2, "Omada Hardware Controller OC220 V2"),
        "oc300": (FIXED_OC300, "Omada Hardware Controller OC300"),
        "oc400": (FIXED_OC400, "Omada Hardware Controller OC400"),
    }

    if norm_plat in thresholds:
        fixed_tuple, label = thresholds[norm_plat]
        fixed_str = FIXED_DISPLAY[norm_plat]
        if version < fixed_tuple:
            return (
                True,
                fixed_str,
                (
                    f"{label} {ver_str} (< {fixed_str}) is vulnerable to {TARGET_CVE} "
                    f"(cluster-coordination service unsafe reflection RCE); upgrade to {fixed_str} or later."
                ),
            )
        return (
            False,
            fixed_str,
            f"{label} {ver_str} is patched (>= {fixed_str}) against {TARGET_CVE}.",
        )

    # Generic Software Controller fallback when OS is unspecified
    if version < FIXED_WINDOWS:
        return (
            True,
            FIXED_DISPLAY["software"],
            (
                f"TP-Link Omada Software Controller {ver_str} (< {FIXED_DISPLAY['windows']} Windows / "
                f"< {FIXED_DISPLAY['linux']} Linux) is vulnerable to {TARGET_CVE}; upgrade to "
                f"{FIXED_DISPLAY['windows']}+ (Windows) or {FIXED_DISPLAY['linux']}+ (Linux)."
            ),
        )
    if version < FIXED_LINUX:
        return (
            True,
            FIXED_DISPLAY["linux"],
            (
                f"TP-Link Omada Software Controller {ver_str} is below the Linux patched release "
                f"({FIXED_DISPLAY['linux']}) for {TARGET_CVE} (already patched if running on Windows >= {FIXED_DISPLAY['windows']})."
            ),
        )
    return (
        False,
        FIXED_DISPLAY["linux"],
        f"TP-Link Omada Software Controller {ver_str} is patched (>= {FIXED_DISPLAY['linux']}) against {TARGET_CVE}.",
    )


def _extract_omada_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"omada\s+(?:controller|software|sdn)|controllerver", content, re.IGNORECASE):
        indicators["omada_controller_detected"] = "true"
    for model in ("OC220", "OC300", "OC400"):
        if re.search(rf"\b{model}\b", content, re.IGNORECASE):
            indicators["hardware_model"] = model
            break
    return indicators


class OmadaControllerAuditPlugin(BasePlugin):
    name = "omada_controller_cve_2026_126502_audit"
    description = (
        "Passive version compliance check for TP-Link Omada Controller cluster-coordination "
        "unsafe reflection RCE vulnerability (CVE-2026-126502, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "TP-Link Omada Controller RCE Compliance Audit (CVE-2026-126502)",
            "description": (
                "Passive version compliance check for TP-Link Omada Controller "
                "cluster-coordination unsafe reflection RCE vulnerability."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-126502",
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
                if any(tok in str(v).lower() for tok in ("omada", "tplink", "tp-link", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str, platform_hint: str = ""
    ) -> Tuple[Optional[Tuple[str, Tuple[int, int, int, int]]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_res: Optional[Tuple[str, Tuple[int, int, int, int]]] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_omada_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("omada", "tp-link", "tplink", "oc220", "oc300", "oc400"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_res = parse_omada_version(content, platform_hint=platform_hint)
                    if parsed_res is not None:
                        plat, ver = parsed_res
                        evidence.append(
                            f"Omada Controller version extracted from {os.path.basename(path_str)}: "
                            f"{_format_ver(ver, plat)} ({plat})"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_res, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "omada.properties",
            "manage.conf",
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

            indicators.update(_extract_omada_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("omada", "tp-link", "tplink", "oc220", "oc300", "oc400")
            ):
                continue

            if parsed_res is None:
                parsed = parse_omada_version(content, platform_hint=platform_hint)
                if parsed is not None:
                    parsed_res = parsed
                    plat, ver = parsed
                    evidence.append(
                        f"Omada Controller version extracted from {fname}: "
                        f"{_format_ver(ver, plat)} ({plat})"
                    )

        return parsed_res, indicators, evidence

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
                if (use_https is False or (use_https is None and port in (80, 8088)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}:8043",
            f"http://{host}:8088",
            f"https://{host}",
            f"https://{host}:8443",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self,
        target: str,
        timeout: int,
        port: Optional[int],
        use_https: Optional[bool],
        platform_hint: str = "",
    ) -> Tuple[Optional[Tuple[str, Tuple[int, int, int, int]]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        omada_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/info", "/api/v2/loginStatus", "/login", "/"):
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
                if any(tok in combined.lower() for tok in ("omada", "controllerver", "tp-link")):
                    omada_detected = True

                indicators.update(_extract_omada_indicators(combined))

                if omada_detected:
                    parsed = parse_omada_version(combined, platform_hint=platform_hint)
                    if parsed is not None:
                        evidence.append(f"Extracted Omada Controller version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, omada_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        platform_hint = str(self.options.get("platform") or "")
        raw_version = self.options.get("omada_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        omada_detected = False
        parsed: Optional[Tuple[str, Tuple[int, int, int, int]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_omada_version(str(raw_version), platform_hint=platform_hint)
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(
                str(project_dir), platform_hint=platform_hint
            )
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, omada_detected, indicators, http_ev = (
                self._probe_http_endpoints(
                    self.target, timeout, port, use_https, platform_hint=platform_hint
                )
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "TP-Link Omada Controller instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if omada_detected
                else (
                    "Target endpoint responsive, but no TP-Link Omada Controller metadata observed."
                    if service_responsive
                    else "Could not passively determine TP-Link Omada Controller version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if omada_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Upgrade Omada Software Controller to 6.4.0.53+ (Linux) / 6.3.0.111+ (Windows), "
                    "or Hardware Controller OC220 V1 (1.8.12+), OC220 V2 (2.7.12+), OC300 (1.37.12+), OC400 (1.15.12+)."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        platform, ver_tuple = parsed
        vuln, fixed, reason = evaluate_omada_version(ver_tuple, platform=platform)
        ver_display = _format_ver(ver_tuple, platform)

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "detected_platform": platform,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade TP-Link Omada Controller to {fixed} or later and restrict "
                    "internal cluster-coordination ports from untrusted networks."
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
            "detected_platform": platform,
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
        description="TP-Link Omada Controller RCE Compliance Audit (CVE-2026-126502)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Omada Controller hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="omada_version",
        help="Override detected Omada Controller version (e.g. 6.4.0.52 or 'OC300 1.37.11')",
    )
    parser.add_argument(
        "--platform",
        choices=("linux", "windows", "oc220v1", "oc220v2", "oc300", "oc400"),
        help="Optional Omada Controller platform or hardware model",
    )
    parser.add_argument("--port", type=int, help="Optional Omada Controller HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Omada Controller deployment directory or manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.omada_version:
        opts["omada_version"] = args.omada_version
    if args.platform:
        opts["platform"] = args.platform
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(OmadaControllerAuditPlugin(args.target, opts).run_audit())
