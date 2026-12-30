#!/usr/bin/env python3
"""
RTMS Audit Plugin — Ubiquiti UniFi OS Security Compliance Audit
Target CVEs (Ubiquiti Security Advisory Bulletin 075):
  - CVE-2026-162355 (CVSS v3.1: 9.6, Critical):
    External Control of File Name or Path vulnerability in UniFi OS allowing low-privilege
    network actors to obtain sensitive information and make unauthorized directory account changes.
  - CVE-2026-162356 (CVSS v3.1: 9.6, Critical):
    Missing Authorization vulnerability in UniFi OS allowing low-privilege network actors to
    obtain sensitive information for unauthorized external directory user account changes.
  - CVE-2026-162357 (CVSS v3.1: 9.0, Critical):
    Session Isolation vulnerability in UniFi OS allowing network actors under certain conditions
    to bypass authentication and gain unauthorized access to the host device.

Affected & Patched Versions:
  - UniFi OS Appliances (Cloud Keys, Dream Machines, UNVR, Cloud Gateways, etc.): < 6.1.13 -> Patched in 6.1.13+
  - UniFi OS Server: < 6.0.27 -> Patched in 6.0.27+
  - UniFi Express 7: < 5.2.18 -> Patched in 5.2.18+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/api/system`, `/proxy/network/api/s/default/stat/sysinfo`, `/status`,
`/api/info`, and `/` (default ports 443, 8443, 80, 11443).
Does NOT attempt authentication, path traversal, or state-changing requests.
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


TARGET_CVES: List[str] = ["CVE-2026-162355", "CVE-2026-162356", "CVE-2026-162357"]
CVSS_SCORE = 9.6
DEFAULT_PORTS = (443, 8443, 80, 11443)

FIXED_APPLIANCE: Tuple[int, int, int] = (6, 1, 13)
FIXED_SERVER: Tuple[int, int, int] = (6, 0, 27)
FIXED_EXPRESS7: Tuple[int, int, int] = (5, 2, 18)

FIXED_APPLIANCE_STR = "6.1.13"
FIXED_SERVER_STR = "6.0.27"
FIXED_EXPRESS7_STR = "5.2.18"


def _normalize_variant(raw_variant: str) -> str:
    low = (raw_variant or "").strip().lower()
    if any(tok in low for tok in ("express 7", "express7", "ux7", "express_7")):
        return "express7"
    if any(tok in low for tok in ("unifi os server", "os_server", "os-server", "server")):
        return "server"
    return "appliance"


def parse_unifi_os_version(
    text: str, variant_hint: str = ""
) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """
    Parse a UniFi OS version string into (variant, (major, minor, patch)).
    Variants: 'appliance', 'server', 'express7'.
    Examples:
      - '6.1.12' -> ('appliance', (6, 1, 12))
      - 'UniFi OS 6.1.13' -> ('appliance', (6, 1, 13))
      - 'UniFi OS Server 6.0.26' -> ('server', (6, 0, 26))
      - 'UniFi Express 7 5.2.17' -> ('express7', (5, 2, 17))
    """
    if not text:
        return None

    clean = text.strip()
    detected_variant = _normalize_variant(variant_hint) if variant_hint else ""

    if not detected_variant:
        if re.search(r"\b(?:unifi\s*)?express\s*7\b|\bux7\b", clean, re.IGNORECASE):
            detected_variant = "express7"
        elif re.search(r"\bunifi\s*os\s*server\b", clean, re.IGNORECASE):
            detected_variant = "server"

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            model_blob = " ".join(
                str(data.get(k, ""))
                for k in ("product", "model", "hardware", "platform", "device", "name", "type")
            )
            if not detected_variant and model_blob.strip():
                if re.search(r"express\s*7|ux7", model_blob, re.IGNORECASE):
                    detected_variant = "express7"
                elif re.search(r"os\s*server|server", model_blob, re.IGNORECASE):
                    detected_variant = "server"

            for key in ("unifi_os_version", "firmware_version", "os_version", "firmware", "version"):
                val = str(data.get(key, "")).strip()
                if val and (
                    key != "version"
                    or "unifi" in clean.lower()
                    or "ubnt" in clean.lower()
                    or "ubiquiti" in clean.lower()
                ):
                    m_json = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", val)
                    if m_json:
                        return (
                            detected_variant or "appliance",
                            (int(m_json.group(1)), int(m_json.group(2)), int(m_json.group(3))),
                        )
    except Exception:
        pass

    patterns = [
        r"(?:unifi\s*express\s*7|ux7)[^\n]{0,40}?v?(\d+)\.(\d+)\.(\d+)",
        r"(?:unifi\s*os\s*server)[^\n]{0,40}?v?(\d+)\.(\d+)\.(\d+)",
        r"unifi_?os_?version\s*[:=]\s*[\"']?v?(\d+)\.(\d+)\.(\d+)",
        r"(?:unifi\s*os|unifi-os|ubnt)[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:unifi_?os_?version|os_version|firmware_version|version)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-_+][0-9A-Za-z.-]+)?\s*$",
    ]
    for idx, pat in enumerate(patterns):
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            variant = detected_variant
            if not variant:
                if idx == 0:
                    variant = "express7"
                elif idx == 1:
                    variant = "server"
                else:
                    variant = "appliance"
            return (variant, (int(m.group(1)), int(m.group(2)), int(m.group(3))))

    return None


def evaluate_unifi_os_version(
    version: Tuple[int, int, int], variant: str = "appliance"
) -> Tuple[bool, str, str]:
    """
    Evaluate a UniFi OS version tuple against CVE-2026-162355 / 162356 / 162357.
    Returns (is_vulnerable, fixed_version, reason).
    """
    norm_variant = _normalize_variant(variant)
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if norm_variant == "express7":
        if version < FIXED_EXPRESS7:
            return (
                True,
                FIXED_EXPRESS7_STR,
                (
                    f"UniFi Express 7 (UniFi OS {ver_str} < {FIXED_EXPRESS7_STR}) is vulnerable to "
                    f"CVE-2026-162355, CVE-2026-162356, and CVE-2026-162357 (path/authorization "
                    f"exposure and session isolation bypass); upgrade to {FIXED_EXPRESS7_STR} or later."
                ),
            )
        return (
            False,
            FIXED_EXPRESS7_STR,
            f"UniFi Express 7 ({ver_str}) is patched (>= {FIXED_EXPRESS7_STR}) against {', '.join(TARGET_CVES)}.",
        )

    if norm_variant == "server":
        if version < FIXED_SERVER:
            return (
                True,
                FIXED_SERVER_STR,
                (
                    f"UniFi OS Server {ver_str} (< {FIXED_SERVER_STR}) is vulnerable to "
                    f"CVE-2026-162355, CVE-2026-162356, and CVE-2026-162357 (path/authorization "
                    f"exposure and session isolation bypass); upgrade to {FIXED_SERVER_STR} or later."
                ),
            )
        return (
            False,
            FIXED_SERVER_STR,
            f"UniFi OS Server {ver_str} is patched (>= {FIXED_SERVER_STR}) against {', '.join(TARGET_CVES)}.",
        )

    if version < FIXED_APPLIANCE:
        return (
            True,
            FIXED_APPLIANCE_STR,
            (
                f"UniFi OS {ver_str} (< {FIXED_APPLIANCE_STR}) is vulnerable to "
                f"CVE-2026-162355, CVE-2026-162356, and CVE-2026-162357 (path/authorization "
                f"exposure and session isolation bypass); upgrade to {FIXED_APPLIANCE_STR} or later."
            ),
        )

    return (
        False,
        FIXED_APPLIANCE_STR,
        f"UniFi OS {ver_str} is patched (>= {FIXED_APPLIANCE_STR}) against {', '.join(TARGET_CVES)}.",
    )


def _extract_unifi_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"unifi\s*os|ubnt|ubiquiti", content, re.IGNORECASE):
        indicators["unifi_os_detected"] = "true"
    if re.search(r"express\s*7|ux7", content, re.IGNORECASE):
        indicators["variant"] = "express7"
    elif re.search(r"unifi\s*os\s*server", content, re.IGNORECASE):
        indicators["variant"] = "server"
    return indicators


class UniFiOSComplianceAuditPlugin(BasePlugin):
    name = "unifi_os_cve_2026_162355_audit"
    description = (
        "Passive version compliance check for Ubiquiti UniFi OS path/authorization exposure "
        "and session isolation bypass vulnerabilities (CVE-2026-162355 / CVE-2026-162356 / "
        "CVE-2026-162357, CVSS 9.6)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "Ubiquiti UniFi OS Security Compliance Audit (CVE-2026-162355)",
            "description": (
                "Passive version compliance check for Ubiquiti UniFi OS path/authorization "
                "exposure and session isolation bypass vulnerabilities."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-162355, CVE-2026-162356, CVE-2026-162357",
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
                if any(tok in str(v).lower() for tok in ("unifi", "ubnt", "ubiquiti", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str, variant_hint: str = ""
    ) -> Tuple[Optional[Tuple[str, Tuple[int, int, int]]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_res: Optional[Tuple[str, Tuple[int, int, int]]] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_unifi_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("unifi", "ubnt", "ubiquiti"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_res = parse_unifi_os_version(content, variant_hint=variant_hint)
                    if parsed_res is not None:
                        ver = parsed_res[1]
                        evidence.append(
                            f"UniFi OS version extracted from {os.path.basename(path_str)}: "
                            f"{ver[0]}.{ver[1]}.{ver[2]} ({parsed_res[0]})"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_res, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "unifi-os.json",
            "system.properties",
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

            indicators.update(_extract_unifi_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("unifi", "ubnt", "ubiquiti")
            ):
                continue

            if parsed_res is None:
                parsed = parse_unifi_os_version(content, variant_hint=variant_hint)
                if parsed is not None:
                    parsed_res = parsed
                    ver = parsed[1]
                    evidence.append(
                        f"UniFi OS version extracted from {fname}: "
                        f"{ver[0]}.{ver[1]}.{ver[2]} ({parsed[0]})"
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
            scheme = "http" if (use_https is False or (use_https is None and port == 80)) else "https"
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"https://{host}:8443",
            f"https://{host}:11443",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self,
        target: str,
        timeout: int,
        port: Optional[int],
        use_https: Optional[bool],
        variant_hint: str = "",
    ) -> Tuple[Optional[Tuple[str, Tuple[int, int, int]]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        unifi_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in (
                "/api/system",
                "/proxy/network/api/s/default/stat/sysinfo",
                "/status",
                "/api/info",
                "/",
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
                if any(tok in combined.lower() for tok in ("unifi", "ubiquiti", "ubnt")):
                    unifi_detected = True

                indicators.update(_extract_unifi_indicators(combined))

                if unifi_detected:
                    parsed = parse_unifi_os_version(combined, variant_hint=variant_hint)
                    if parsed is not None:
                        evidence.append(f"Extracted UniFi OS version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, unifi_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        variant_hint = str(self.options.get("variant") or "")
        raw_version = self.options.get("unifi_os_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        unifi_detected = False
        parsed: Optional[Tuple[str, Tuple[int, int, int]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_unifi_os_version(str(raw_version), variant_hint=variant_hint)
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(
                str(project_dir), variant_hint=variant_hint
            )
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, unifi_detected, indicators, http_ev = (
                self._probe_http_endpoints(
                    self.target, timeout, port, use_https, variant_hint=variant_hint
                )
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "UniFi OS instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if unifi_detected
                else (
                    "Target endpoint responsive, but no UniFi OS version metadata observed."
                    if service_responsive
                    else "Could not passively determine UniFi OS version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if unifi_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade UniFi OS appliances to {FIXED_APPLIANCE_STR}+, "
                    f"UniFi OS Server to {FIXED_SERVER_STR}+, or UniFi Express 7 to {FIXED_EXPRESS7_STR}+."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        variant, ver_tuple = parsed
        vuln, fixed, reason = evaluate_unifi_os_version(ver_tuple, variant=variant)
        ver_display = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(TARGET_CVES),
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "detected_variant": variant,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade immediately to {fixed} or later per Ubiquiti Security Advisory Bulletin 075."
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
            "detected_variant": variant,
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
        description="Ubiquiti UniFi OS Security Compliance Audit (CVE-2026-162355 / 162356 / 162357)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target UniFi OS hostname/IP, URL, or local inventory/manifest directory",
    )
    parser.add_argument(
        "--version",
        dest="unifi_os_version",
        help="Override detected UniFi OS version (e.g. 6.1.12 or 'UniFi OS Server 6.0.26')",
    )
    parser.add_argument(
        "--variant",
        choices=("appliance", "server", "express7"),
        help="Optional UniFi OS product variant (appliance, server, express7)",
    )
    parser.add_argument("--port", type=int, help="Optional UniFi OS HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local UniFi OS inventory/manifest directory or file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.unifi_os_version:
        opts["unifi_os_version"] = args.unifi_os_version
    if args.variant:
        opts["variant"] = args.variant
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(UniFiOSComplianceAuditPlugin(args.target, opts).run_audit())
