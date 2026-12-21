#!/usr/bin/env python3
"""
RTMS Audit Plugin — Linksys Velop LN1100 Firmware Multi-CVE Compliance Audit
Target CVEs (Linksys Velop LN1100):
  - CVE-2026-156256 (CVSS v4.0: 10.0, Critical): OS command injection in BLE btsetup
    provisioning GATT service (`sub_13778` in `/usr/bin/btsetup`), affecting firmware
    `1.0.9.216616`, `1.0.1.213146`, and `1.0.8.216033`.
  - CVE-2026-156255 (CVSS v4.0: 9.4, Critical): Path traversal in `/cgi-bin/container.cgi`
    (`1.0.9.216616`).
  - CVE-2026-156254 (CVSS v4.0: 9.4, Critical): OS command injection in JNAP Diagnostics
    `ExecSysCommand` (`1.0.9.216616`).
  - CVE-2026-156241 (CVSS v4.0: 9.4, Critical): OS command injection in JNAP Action Handler
    `BTRequestGetSmartConnectStatus` (`1.0.9.216616`).
  - CVE-2026-156240 (CVSS v4.0: 9.4, Critical): OS command injection in JNAP Action Handler
    `BTRequestStartSmartConnectClient` (`1.0.9.216616`).
  - CVE-2026-156239 (CVSS v4.0: 9.4, Critical): OS command injection in JNAP Action Handler
    `BTRequestGetSmartConnectStatus` (`1.0.9.216616`).
  - CVE-2026-156238 (CVSS v4.0: 9.4, Critical): OS command injection in SmartConnect
    `Ol_SetSmartConnectServer` (`1.0.9.216616`).

Affected Firmware Versions:
  - Linksys Velop LN1100: <= 1.0.9.216616 (including 1.0.1.213146, 1.0.8.216033, 1.0.9.216616)

Strictly read-only passive firmware compliance check via supplied firmware version (`--version`),
local device inventory/export inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
inspection of `/`, `/sysinfo.cgi`, `/ui/dynamic/login.html`, and `/JNAP/`.
Does NOT send JNAP action mutations, CGI parameters, or BLE payloads.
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


TARGET_CVES: List[str] = [
    "CVE-2026-156256",
    "CVE-2026-156255",
    "CVE-2026-156254",
    "CVE-2026-156241",
    "CVE-2026-156240",
    "CVE-2026-156239",
    "CVE-2026-156238",
]
PRIMARY_CVE = "CVE-2026-156256"
CVSS_SCORE = 10.0
MAX_VULN_VERSION = (1, 0, 9, 216616)
MIN_PATCHED_DESCRIPTION = "> 1.0.9.216616 (latest Linksys security firmware)"
DEFAULT_PORTS = (80, 443, 8080, 8443)


def _parse_ver_quad(ver_str: str) -> Optional[Tuple[int, int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)\.(\d+)", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))


def parse_linksys_ln1100_version(text: str) -> Optional[Tuple[str, int, int, int, int]]:
    """
    Parse Linksys Velop LN1100 model & firmware version into (model, major, minor, patch, build).
    Examples:
      - '1.0.9.216616' -> ('LN1100', 1, 0, 9, 216616)
      - 'Linksys Velop LN1100 1.0.8.216033' -> ('LN1100', 1, 0, 8, 216033)
      - 'firmwareVersion=1.0.9.216616' -> ('LN1100', 1, 0, 9, 216616)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            model = str(data.get("model") or data.get("modelNumber") or "LN1100").strip()
            for k in ("firmwareVersion", "firmware_version", "firmware", "version"):
                val = str(data.get(k, "")).strip()
                if val:
                    vt = _parse_ver_quad(val)
                    if vt:
                        norm = "LN1100" if "ln1100" in model.lower() else model
                        return (norm, vt[0], vt[1], vt[2], vt[3])
    except Exception:
        pass

    m_model_ver = re.search(
        r"(LN1100)[^0-9\r\n]{0,60}(?:firmwareVersion|firmware|fw|version|ver)?[^0-9\r\n]{0,20}v?(\d+\.\d+\.\d+\.\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_model_ver:
        vt = _parse_ver_quad(m_model_ver.group(2))
        if vt:
            return ("LN1100", vt[0], vt[1], vt[2], vt[3])

    m_labeled = re.search(
        r"(?:firmwareVersion|firmware\s*(?:version|ver)|fw\s*version)\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+\.\d+)",
        clean,
        re.IGNORECASE,
    )
    if m_labeled:
        vt = _parse_ver_quad(m_labeled.group(1))
        if vt:
            other_model = re.search(r"\bmodel(?:Number)?\s*[:=]\s*([A-Za-z0-9_-]+)", clean, re.IGNORECASE)
            model_name = other_model.group(1) if other_model else "LN1100"
            if "ln1100" in model_name.lower():
                model_name = "LN1100"
            return (model_name, vt[0], vt[1], vt[2], vt[3])

    m_raw = re.match(r"^\s*v?(\d+\.\d+\.\d+\.\d+)(?:[-_+][0-9A-Za-z.-]+)?\s*$", clean)
    if m_raw:
        vt = _parse_ver_quad(m_raw.group(1))
        if vt:
            return ("LN1100", vt[0], vt[1], vt[2], vt[3])

    return None


def evaluate_linksys_ln1100_version(
    model: str, major: int, minor: int, patch: int, build: int
) -> Tuple[bool, str, str]:
    """
    Evaluate Linksys Velop LN1100 firmware version against the 7 critical LN1100 CVEs.
    Returns (is_vulnerable, remediation_target, reason).
    """
    ver = (major, minor, patch, build)
    disp = f"{major}.{minor}.{patch}.{build}"

    if model and "ln1100" not in model.lower():
        return (
            False,
            MIN_PATCHED_DESCRIPTION,
            f"Detected device model '{model}' is not Linksys Velop LN1100; not directly matched by this audit.",
        )

    if ver <= MAX_VULN_VERSION:
        return (
            True,
            MIN_PATCHED_DESCRIPTION,
            (
                f"Linksys Velop LN1100 firmware {disp} (<= 1.0.9.216616) is vulnerable to "
                f"{', '.join(TARGET_CVES)} (max CVSS v4.0: {CVSS_SCORE}); upgrade above 1.0.9.216616 "
                f"and restrict management/BLE interfaces."
            ),
        )

    return (
        False,
        MIN_PATCHED_DESCRIPTION,
        f"Linksys Velop LN1100 firmware {disp} (> 1.0.9.216616) exceeds the known affected firmware builds.",
    )


class LinksysVelopLn1100AuditPlugin(BasePlugin):
    name = "linksys_velop_ln1100_cve_2026_156256_audit"
    description = (
        "Passive firmware compliance check for Linksys Velop LN1100 command injection, "
        "path traversal, and BLE btsetup vulnerabilities (7 CVEs led by CVE-2026-156256, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": self.name,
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
                s = str(v).lower()
                if any(tok in s for tok in ("linksys", "velop", "ln1100", "jnap", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[str, int, int, int, int]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "device_info.json",
            "sysinfo.txt",
            "sysinfo.cgi",
            "firmware.txt",
            "version.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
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

            parsed = parse_linksys_ln1100_version(content)
            if parsed:
                evidence.append(
                    f"Linksys firmware metadata extracted from {fname}: {parsed[0]} {parsed[1]}.{parsed[2]}.{parsed[3]}.{parsed[4]}"
                )
                return parsed, evidence

        return None, evidence

    def _build_base_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}"]
        return [f"https://{host}", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[str, int, int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        linksys_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/sysinfo.cgi", "/ui/dynamic/login.html", "/JNAP/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,text/plain,*/*"},
                )
                body = ""
                headers: Dict[str, str] = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                if server_hdr:
                    evidence.append(f"{url} Server: {server_hdr}")

                combined = f"{server_hdr}\n{body}"
                if any(tok in combined.lower() for tok in ("linksys", "velop", "ln1100", "jnap")):
                    linksys_detected = True

                parsed = parse_linksys_ln1100_version(combined)
                if parsed:
                    evidence.append(f"Extracted Linksys Velop LN1100 metadata from {url}")
                    return parsed, True, True, evidence

        return None, service_responsive, linksys_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("firmware_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        linksys_detected = False
        parsed: Optional[Tuple[str, int, int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_linksys_ln1100_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, linksys_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "Linksys Velop interface detected, but exact LN1100 firmware version was not exposed passively."
                if linksys_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no Linksys Velop LN1100 firmware metadata observed."
                    if service_responsive
                    else "Could not passively determine Linksys Velop LN1100 firmware version."
                )
            )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if linksys_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Verify Linksys Velop LN1100 firmware version via admin console, update beyond "
                    "1.0.9.216616 if available, disable WAN administration, and isolate management VLANs."
                ),
                "evidence": evidence,
            }

        model, major, minor, patch, build = parsed
        vuln, fixed, reason = evaluate_linksys_ln1100_version(model, major, minor, patch, build)
        ver_display = f"{major}.{minor}.{patch}.{build}"

        if vuln:
            return {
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
                    "Update Linksys Velop LN1100 firmware beyond 1.0.9.216616 when available from Linksys, "
                    "disable remote WAN management, restrict JNAP/CGI access to trusted LAN subnets, "
                    "and disable Bluetooth provisioning if unpatched."
                ),
                "evidence": evidence,
            }

        return {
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Linksys Velop LN1100 Firmware Multi-CVE Compliance Audit (CVE-2026-156256)"
    )
    parser.add_argument("--target", required=True, help="Target router URL, hostname/IP, or local inventory directory")
    parser.add_argument("--version", dest="firmware_version", help="Override detected firmware version (e.g. 1.0.9.216616)")
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS management port")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with device inventory/exports")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.firmware_version:
        opts["firmware_version"] = args.firmware_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(LinksysVelopLn1100AuditPlugin(args.target, opts).run_audit())
