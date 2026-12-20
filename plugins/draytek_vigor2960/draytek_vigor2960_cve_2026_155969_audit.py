#!/usr/bin/env python3
"""
RTMS Audit Plugin — DrayTek Vigor2960 Firmware Command Injection Compliance Audit
Target CVEs:
  - CVE-2026-155969 (CVSS v4.0: 9.4, Critical): OS command injection in Switch Management
    (`setSWMOption` in `/cgi-bin/mainfunction.cgi`).
  - CVE-2026-155968 (CVSS v4.0: 9.4, Critical): OS command injection in `delete_wlan_profile`.
  - CVE-2026-155967 (CVSS v4.0: 9.4, Critical): OS command injection in `delete_map_profile`.
  - CVE-2026-155966 (CVSS v4.0: 9.4, Critical): OS command injection in `set_ap_map_config`.

Affected & Patched Firmware Versions:
  - DrayTek Vigor2960: <= 1.5.1.6 (Fixed in 1.5.1.7)

Strictly read-only passive firmware compliance check via supplied firmware version (`--version`),
local device inventory/export inspection (`--project-dir`), or non-intrusive unauthenticated
HTTP/HTTPS `GET` inspection of passive web UI pages (`/`, `/weblogin.htm`, `/doc/version.txt`).
Does NOT send CGI configuration requests, authentication attempts, or state-changing payloads.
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
    "CVE-2026-155969",
    "CVE-2026-155968",
    "CVE-2026-155967",
    "CVE-2026-155966",
]
PRIMARY_CVE = "CVE-2026-155969"
CVSS_SCORE = 9.4
MAX_VULN_VERSION = (1, 5, 1, 6)
FIXED_VERSION = "1.5.1.7"


def _parse_ver_quad(ver_str: str) -> Optional[Tuple[int, int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))


def parse_vigor2960_version(text: str) -> Optional[Tuple[str, int, int, int, int]]:
    """
    Parse DrayTek Vigor model & firmware version into (model, major, minor, patch, build).
    Examples:
      - '1.5.1.6' -> ('Vigor2960', 1, 5, 1, 6)
      - 'DrayTek Vigor2960 1.5.1.6' -> ('Vigor2960', 1, 5, 1, 6)
      - 'Vigor 2960 Firmware Version: v1.5.1.7' -> ('Vigor2960', 1, 5, 1, 7)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            model = str(data.get("model") or data.get("product") or "Vigor2960").strip()
            for k in ("firmware_version", "firmware", "version"):
                val = str(data.get(k, "")).strip()
                if val:
                    vt = _parse_ver_quad(val)
                    if vt:
                        norm_model = "Vigor2960" if re.search(r"2960", model, re.IGNORECASE) else model
                        return (norm_model, vt[0], vt[1], vt[2], vt[3])
    except Exception:
        pass

    m_model_ver = re.search(
        r"(Vigor\s*2960)[^0-9\r\n]{0,40}(?:firmware|fw|version|ver)?[^0-9\r\n]{0,15}v?(\d+\.\d+\.\d+(?:\.\d+)?)",
        clean,
        re.IGNORECASE,
    )
    if m_model_ver:
        vt = _parse_ver_quad(m_model_ver.group(2))
        if vt:
            return ("Vigor2960", vt[0], vt[1], vt[2], vt[3])

    m_labeled = re.search(
        r"(?:firmware\s*(?:version|ver)|fw\s*version)\s*[:=]\s*v?(\d+\.\d+\.\d+(?:\.\d+)?)",
        clean,
        re.IGNORECASE,
    )
    if m_labeled:
        vt = _parse_ver_quad(m_labeled.group(1))
        if vt:
            other_model = re.search(r"\bVigor\s*(\d{3,4}[A-Za-z]*)\b", clean, re.IGNORECASE)
            model_name = f"Vigor{other_model.group(1)}" if other_model else "Vigor2960"
            return (model_name, vt[0], vt[1], vt[2], vt[3])

    m_raw = re.match(r"^\s*v?(\d+\.\d+\.\d+(?:\.\d+)?)(?:[-_+][0-9A-Za-z.-]+)?\s*$", clean)
    if m_raw:
        vt = _parse_ver_quad(m_raw.group(1))
        if vt:
            return ("Vigor2960", vt[0], vt[1], vt[2], vt[3])

    return None


def evaluate_vigor2960_version(
    model: str, major: int, minor: int, patch: int, build: int
) -> Tuple[bool, str, str]:
    """
    Evaluate DrayTek Vigor2960 firmware version against CVE-2026-155969 / 155968 / 155967 / 155966.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch, build)
    disp = f"{major}.{minor}.{patch}.{build}"

    if model and "2960" not in model.lower():
        return (
            False,
            FIXED_VERSION,
            f"Detected device model '{model}' is not DrayTek Vigor2960; not directly matched by this Vigor2960 audit.",
        )

    if ver <= MAX_VULN_VERSION:
        return (
            True,
            FIXED_VERSION,
            (
                f"DrayTek Vigor2960 firmware {disp} (<= 1.5.1.6) is vulnerable to "
                f"{', '.join(TARGET_CVES)} (CVSS v4.0: {CVSS_SCORE}); fixed in {FIXED_VERSION}."
            ),
        )

    return (
        False,
        FIXED_VERSION,
        f"DrayTek Vigor2960 firmware {disp} is patched (>= {FIXED_VERSION}) against {', '.join(TARGET_CVES)}.",
    )


class DraytekVigor2960AuditPlugin(BasePlugin):
    name = "draytek_vigor2960_cve_2026_155969_audit"
    description = (
        "Passive firmware compliance check for DrayTek Vigor2960 OS command injection "
        "vulnerabilities (CVE-2026-155969 / 155968 / 155967 / 155966, CVSS 9.4)"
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
            return bool(ports & {80, 443, 8080, 8443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 8080, 8443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("draytek", "vigor", "http", "https")):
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
            "firmware.txt",
            "version.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "weblogin.htm",
            "status.html",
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

            parsed = parse_vigor2960_version(content)
            if parsed:
                evidence.append(
                    f"DrayTek firmware metadata extracted from {fname}: {parsed[0]} {parsed[1]}.{parsed[2]}.{parsed[3]}.{parsed[4]}"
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
        draytek_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/weblogin.htm", "/doc/version.txt"):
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
                if any(tok in combined.lower() for tok in ("draytek", "vigor2960", "vigor 2960", "vigor")):
                    draytek_detected = True

                parsed = parse_vigor2960_version(combined)
                if parsed:
                    evidence.append(f"Extracted DrayTek Vigor2960 metadata from {url}")
                    return parsed, True, True, evidence

        return None, service_responsive, draytek_detected, evidence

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
        draytek_detected = False
        parsed: Optional[Tuple[str, int, int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_vigor2960_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, draytek_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if draytek_detected:
                finding = (
                    "DrayTek Vigor web interface detected, but exact firmware version was not exposed passively. "
                    "Verify via router management console or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no DrayTek Vigor2960 firmware metadata observed."
            else:
                finding = "Could not passively determine DrayTek Vigor2960 firmware version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if draytek_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify DrayTek Vigor2960 firmware version and upgrade from <= 1.5.1.6 to {FIXED_VERSION} or later. "
                    "Restrict WAN management access via ACLs/VPN."
                ),
                "evidence": evidence,
            }

        model, major, minor, patch, build = parsed
        vuln, fixed, reason = evaluate_vigor2960_version(model, major, minor, patch, build)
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
                    f"Upgrade DrayTek Vigor2960 firmware immediately to {fixed} or later. "
                    "Disable remote HTTP/HTTPS administration from untrusted networks and enforce VPN-only management."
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
        description="DrayTek Vigor2960 Firmware Command Injection Compliance Audit (CVE-2026-155969)"
    )
    parser.add_argument("--target", required=True, help="Target router URL, hostname/IP, or local inventory directory")
    parser.add_argument("--version", dest="firmware_version", help="Override detected firmware version (e.g. 1.5.1.6)")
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
    print(DraytekVigor2960AuditPlugin(args.target, opts).run_audit())
