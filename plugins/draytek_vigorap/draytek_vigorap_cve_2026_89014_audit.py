#!/usr/bin/env python3
"""
RTMS Audit Plugin — DrayTek VigorAP (DrayOS5) Firmware Compliance Audit
Target CVEs:
  - CVE-2026-89014 (CVSS v4.0: 9.3, Critical):
    DrayTek VigorAP 805, 905, and 962C running DrayOS5 firmware before 5.1.2 contain an
    unauthenticated OS command injection vulnerability in the `json_proc` handler of
    `libseeds.so`.
  - CVE-2026-89015 (CVSS v4.0: 9.3, Critical):
    DrayTek VigorAP 805, 905, and 962C running DrayOS5 firmware before 5.1.2 contain an
    authentication bypass vulnerability in `/cgi-bin/webproc.cgi`.

Affected & Patched Firmware Versions:
  - DrayTek VigorAP 805 / 905 / 962C (DrayOS5): < 5.1.2 -> Patched in 5.1.2+

Strictly read-only passive firmware compliance check via supplied version (`--version`),
local device inventory/config export inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` inspection of passive web UI pages (`/`, `/weblogin.htm`,
`/cgi-bin/wlogin.cgi`, `/doc/version.txt`) (default ports 443, 80, 8443, 8080).
Does NOT query `/cgi-bin/webproc.cgi`, send `json_proc` payloads, or modify device state.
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


TARGET_CVES: List[str] = ["CVE-2026-89014", "CVE-2026-89015"]
CVSS_SCORE = 9.3
DEFAULT_PORTS = (443, 80, 8443, 8080)

AFFECTED_MODELS = ("VigorAP 805", "VigorAP 905", "VigorAP 962C")
FIXED_VERSION: Tuple[int, int, int] = (5, 1, 2)
FIXED_VERSION_STR = "5.1.2"


def _parse_ver_triple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _normalize_vigorap_model(raw: str) -> str:
    m = re.search(r"Vigor\s*AP\s*(805|905|962C|[0-9]+[A-Za-z]*)", raw or "", re.IGNORECASE)
    if not m:
        return ""
    suffix = m.group(1).upper()
    return f"VigorAP {suffix}"


def parse_vigorap_version(text: str) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """
    Parse DrayTek VigorAP model & DrayOS5 firmware version into (model, (major, minor, patch)).
    Examples:
      - '5.1.1' -> ('VigorAP', (5, 1, 1))
      - 'DrayTek VigorAP 905 5.1.1' -> ('VigorAP 905', (5, 1, 1))
      - 'VigorAP 962C DrayOS5 v5.1.2' -> ('VigorAP 962C', (5, 1, 2))
    """
    if not text:
        return None

    clean = text.strip()
    model_hint = _normalize_vigorap_model(clean) or "VigorAP"

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            model_raw = str(data.get("model") or data.get("product") or model_hint).strip()
            norm_model = _normalize_vigorap_model(model_raw) or model_raw
            for key in ("firmware_version", "drayos_version", "firmware", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    vt = _parse_ver_triple(val)
                    if vt:
                        return (norm_model, vt)
    except Exception:
        pass

    m_model_ver = re.search(
        r"(Vigor\s*AP\s*(?:805|905|962C|[0-9]+[A-Za-z]*))[^\r\n0-9]{0,50}(?:drayos5|firmware|fw|version|ver)?[^\r\n0-9]{0,15}v?(\d+\.\d+\.\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_model_ver:
        vt = _parse_ver_triple(m_model_ver.group(2))
        if vt:
            return (_normalize_vigorap_model(m_model_ver.group(1)) or model_hint, vt)

    m_drayos = re.search(
        r"(?:drayos\s*5|firmware\s*(?:version|ver)|fw\s*version)\s*[:=\s]\s*v?(\d+\.\d+\.\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_drayos:
        vt = _parse_ver_triple(m_drayos.group(1))
        if vt:
            return (model_hint, vt)

    m_raw = re.match(r"^\s*v?(\d+\.\d+\.\d+)(?:[-_+][0-9A-Za-z.-]+)?\s*$", clean)
    if m_raw:
        vt = _parse_ver_triple(m_raw.group(1))
        if vt:
            return (model_hint, vt)

    return None


def evaluate_vigorap_version(
    model: str, version: Tuple[int, int, int]
) -> Tuple[bool, str, str]:
    """
    Evaluate DrayTek VigorAP DrayOS5 firmware version against CVE-2026-89014 and CVE-2026-89015.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    norm_model = _normalize_vigorap_model(model) or model or "VigorAP"

    if norm_model != "VigorAP" and norm_model not in AFFECTED_MODELS:
        return (
            False,
            FIXED_VERSION_STR,
            f"Detected device model '{norm_model}' is outside the affected VigorAP 805/905/962C DrayOS5 list.",
        )

    if version[0] != 5:
        return (
            False,
            FIXED_VERSION_STR,
            f"DrayTek {norm_model} firmware {ver_str} is not on the affected DrayOS5 5.x branch.",
        )

    if version < FIXED_VERSION:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"DrayTek {norm_model} DrayOS5 firmware {ver_str} (< {FIXED_VERSION_STR}) is vulnerable to "
                f"CVE-2026-89014 and CVE-2026-89015 (unauthenticated OS command injection and auth bypass); "
                f"upgrade to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"DrayTek {norm_model} DrayOS5 firmware {ver_str} is patched (>= {FIXED_VERSION_STR}) against {', '.join(TARGET_CVES)}.",
    )


def _extract_vigorap_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"draytek|vigorap|drayos5", content, re.IGNORECASE):
        indicators["draytek_vigorap_detected"] = "true"
    model = _normalize_vigorap_model(content)
    if model:
        indicators["model"] = model
    return indicators


class DraytekVigorAPAuditPlugin(BasePlugin):
    name = "draytek_vigorap_cve_2026_89014_audit"
    description = (
        "Passive firmware compliance check for DrayTek VigorAP 805/905/962C (DrayOS5) "
        "command injection and auth bypass vulnerabilities (CVE-2026-89014 / CVE-2026-89015, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "DrayTek VigorAP DrayOS5 Firmware Compliance Audit (CVE-2026-89014)",
            "description": (
                "Passive firmware compliance check for DrayTek VigorAP 805/905/962C (DrayOS5) "
                "command injection and auth bypass vulnerabilities."
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-89014, CVE-2026-89015",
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
                if any(tok in str(v).lower() for tok in ("draytek", "vigorap", "drayos", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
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
                indicators.update(_extract_vigorap_indicators(content))
                if (
                    any(tok in content.lower() for tok in ("draytek", "vigorap", "drayos"))
                    or os.path.basename(path_str).upper() == "VERSION"
                ):
                    parsed_res = parse_vigorap_version(content)
                    if parsed_res is not None:
                        model, ver = parsed_res
                        evidence.append(
                            f"DrayTek {model} firmware extracted from {os.path.basename(path_str)}: "
                            f"{ver[0]}.{ver[1]}.{ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_res, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "firmware.txt",
            "device_info.json",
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

            indicators.update(_extract_vigorap_indicators(content))
            if fname != "VERSION" and not any(
                tok in content.lower() for tok in ("draytek", "vigorap", "drayos")
            ):
                continue

            if parsed_res is None:
                parsed = parse_vigorap_version(content)
                if parsed is not None:
                    parsed_res = parsed
                    model, ver = parsed
                    evidence.append(
                        f"DrayTek {model} firmware extracted from {fname}: "
                        f"{ver[0]}.{ver[1]}.{ver[2]}"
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
            scheme = "http" if (use_https is False or (use_https is None and port in (80, 8080))) else "https"
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}",
            f"http://{host}",
            f"https://{host}:8443",
            f"http://{host}:8080",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[str, Tuple[int, int, int]]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        vigorap_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/weblogin.htm", "/cgi-bin/wlogin.cgi", "/doc/version.txt"):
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
                if any(tok in combined.lower() for tok in ("draytek", "vigorap", "drayos")):
                    vigorap_detected = True

                indicators.update(_extract_vigorap_indicators(combined))

                if vigorap_detected:
                    parsed = parse_vigorap_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted DrayTek VigorAP firmware from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, vigorap_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("vigorap_version") or self.options.get("version")
        model_hint = str(self.options.get("model") or "")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        vigorap_detected = False
        parsed: Optional[Tuple[str, Tuple[int, int, int]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            ver_input = f"{model_hint} {raw_version}".strip() if model_hint else str(raw_version)
            parsed = parse_vigorap_version(ver_input)
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, vigorap_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "DrayTek VigorAP device detected, but exact DrayOS5 firmware version was not passively disclosed. "
                "Supply `--version` or inspect local inventory files via `--project-dir`."
                if vigorap_detected
                else (
                    "Target endpoint responsive, but no DrayTek VigorAP firmware metadata observed."
                    if service_responsive
                    else "Could not passively determine DrayTek VigorAP firmware version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if vigorap_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade DrayTek VigorAP 805/905/962C DrayOS5 firmware to {FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        model, ver_tuple = parsed
        vuln, fixed, reason = evaluate_vigorap_version(model, ver_tuple)
        ver_display = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(TARGET_CVES),
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_model": model,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade DrayTek {model} DrayOS5 firmware immediately to {fixed} or later "
                    "and disable remote management exposure on untrusted interfaces."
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
            "detected_model": model,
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
        description="DrayTek VigorAP DrayOS5 Firmware Compliance Audit (CVE-2026-89014 / CVE-2026-89015)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target DrayTek VigorAP hostname/IP, URL, or local inventory directory",
    )
    parser.add_argument(
        "--version",
        dest="vigorap_version",
        help="Override detected DrayOS5 firmware version (e.g. 5.1.1 or 'VigorAP 905 5.1.1')",
    )
    parser.add_argument(
        "--model",
        help="Optional VigorAP model (e.g. 'VigorAP 805', 'VigorAP 905', 'VigorAP 962C')",
    )
    parser.add_argument("--port", type=int, help="Optional VigorAP web UI HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local device inventory directory or config export file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.vigorap_version:
        opts["vigorap_version"] = args.vigorap_version
    if args.model:
        opts["model"] = args.model
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(DraytekVigorAPAuditPlugin(args.target, opts).run_audit())
