#!/usr/bin/env python3
"""
RTMS Audit Plugin — Webmin MiniServ PAM Conversation Authentication Bypass Audit
Target CVE:
  - CVE-2026-156569 (CVSS v4.0: 9.3, Critical): Webmin through 2.680 contains an
    authentication bypass vulnerability in miniserv's full PAM conversation login
    (when optional full PAM conversation / pamany settings are enabled) due to
    improper field parsing in line-oriented authentication handling.

Affected & Patched Versions:
  - Webmin <= 2.680 (Fixed in 2.681+)

Strictly read-only passive version compliance check via supplied version (`--version`),
local Webmin configuration/version directory inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` inspection of MiniServ HTTP headers (`Server: MiniServ/...`)
and login page banners on port 10000 (or custom `--port`).
Does NOT send crafted Host headers, whitespace-injected fields, or login attempts.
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


TARGET_CVE = "CVE-2026-156569"
CVSS_SCORE = 9.3
FIXED_VERSION = "2.681"
FIXED_TUPLE = (2, 681, 0)
DEFAULT_PORT = 10000


def parse_webmin_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Webmin / MiniServ version string into (major, minor, patch).
    Examples:
      - '2.680' -> (2, 680, 0)
      - 'MiniServ/2.680' -> (2, 680, 0)
      - 'Webmin 2.681' -> (2, 681, 0)
      - '{"webmin_version": "2.680"}' -> (2, 680, 0)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("webmin_version", "miniserv_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3) or 0),
                        )
    except Exception:
        pass

    patterns = [
        r"MiniServ/(\d+)\.(\d+)(?:\.(\d+))?",
        r"Webmin\s+(?:version\s+)?v?(\d+)\.(\d+)(?:\.(\d+))?",
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def evaluate_webmin_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Webmin version tuple against CVE-2026-156569.
    Affected: <= 2.680 (i.e. < 2.681).
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}" if patch == 0 else f"{major}.{minor}.{patch}"
    if ver < FIXED_TUPLE:
        return (
            True,
            FIXED_VERSION,
            (
                f"Webmin {disp} (<= 2.680) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, MiniServ PAM conversation authentication bypass); "
                f"fixed in {FIXED_VERSION}."
            ),
        )
    return (
        False,
        FIXED_VERSION,
        f"Webmin {disp} is patched (>= {FIXED_VERSION}) against {TARGET_CVE}.",
    )


class WebminPamAuthAuditPlugin(BasePlugin):
    name = "webmin_pam_auth_cve_2026_156569_audit"
    description = (
        "Passive version compliance check for Webmin MiniServ PAM conversation "
        "authentication bypass vulnerability (CVE-2026-156569, CVSS 9.3)"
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
            return bool(ports & {10000, 443, 8443, 80}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (10000, 443, 8443, 80):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("webmin", "miniserv", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int]], List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        found_parsed: Optional[Tuple[int, int, int]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, indicators

        candidate_files = (
            "version",
            os.path.join("etc", "webmin", "version"),
            "miniserv.conf",
            os.path.join("etc", "webmin", "miniserv.conf"),
            "version.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "docker-compose.yml",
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

            if re.search(r"^\s*pam_conv\s*=\s*1\b", content, re.IGNORECASE | re.MULTILINE):
                indicators["pam_conv"] = "enabled"
                evidence.append(f"Config indicator in {fname}: pam_conv=1 (full PAM conversation enabled)")
            if re.search(r"^\s*pamany\s*=\s*\S+", content, re.IGNORECASE | re.MULTILINE):
                indicators["pamany"] = "configured"
                evidence.append(f"Config indicator in {fname}: pamany configured")

            if found_parsed is None:
                parsed = parse_webmin_version(content)
                if parsed:
                    found_parsed = parsed
                    disp = f"{parsed[0]}.{parsed[1]}" if parsed[2] == 0 else f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Webmin version extracted from {fname}: {disp}")

        return found_parsed, evidence, indicators

    def _build_base_urls(
        self, target: str, port: Optional[int], use_https: Optional[bool]
    ) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        eff_port = port if port is not None else DEFAULT_PORT
        if use_https is True:
            return [f"https://{host}:{eff_port}"]
        if use_https is False:
            return [f"http://{host}:{eff_port}"]
        return [f"https://{host}:{eff_port}", f"http://{host}:{eff_port}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        webmin_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/", "/session_login.cgi"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                )
                headers: Dict[str, str] = {}
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                if "miniserv" in server_hdr.lower():
                    webmin_detected = True
                    parsed_hdr = parse_webmin_version(server_hdr)
                    if parsed_hdr:
                        evidence.append(f"Extracted MiniServ version from Server header at {url}")
                        return parsed_hdr, True, True, evidence

                if "webmin" in body.lower() or "miniserv" in body.lower():
                    webmin_detected = True
                    parsed_body = parse_webmin_version(body)
                    if parsed_body:
                        evidence.append(f"Extracted Webmin version from HTML banner at {url}")
                        return parsed_body, True, True, evidence

        return None, service_responsive, webmin_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("webmin_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        webmin_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_webmin_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, webmin_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if webmin_detected:
                finding = (
                    "Webmin / MiniServ service detected, but exact version was not passively disclosed. "
                    "Verify in /etc/webmin/version or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Webmin/MiniServ version metadata observed."
            else:
                finding = "Could not passively determine Webmin version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if webmin_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify Webmin version and upgrade to {FIXED_VERSION} or later. "
                    "Set `pam_conv=0` in `/etc/webmin/miniserv.conf` if full PAM conversations are not required."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_webmin_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}" if parsed[2] == 0 else f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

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
                    f"Upgrade Webmin immediately to version {fixed} or later. "
                    "As a temporary mitigation, set `pam_conv=0` in `/etc/webmin/miniserv.conf`, restart Webmin, "
                    "and restrict access to port 10000 via VPN or firewall allowlists."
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
        description="Webmin MiniServ PAM Conversation Auth Bypass Compliance Audit (CVE-2026-156569)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Webmin URL, hostname/IP, or local Webmin config directory",
    )
    parser.add_argument(
        "--version",
        dest="webmin_version",
        help="Override detected Webmin version (e.g. 2.680)",
    )
    parser.add_argument("--port", type=int, help="Optional Webmin port (default: 10000)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Webmin directory containing version / miniserv.conf",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.webmin_version:
        opts["webmin_version"] = args.webmin_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(WebminPamAuthAuditPlugin(args.target, opts).run_audit())
