#!/usr/bin/env python3
"""
RTMS Audit Plugin — Grokability Snipe-IT Remote-User Auth Bypass & CSS Sanitizer Compliance Audit
Target CVEs:
  - CVE-2026-156125 (CVSS v4.0: 9.3, Critical): Grokability Snipe-IT before 8.8.1 contains
    an authentication bypass vulnerability in LoginController::loginViaRemoteUser when
    login_remote_user_header_name is set to an HTTP_-prefixed header.
  - CVE-2026-156144 (CVSS v4.0: 9.3, Critical): Snipe-IT before 8.8.1 contains a CSS
    sanitizer bypass vulnerability in show_custom_css() via unsanitized image-set() and
    image() functions.

Affected & Patched Versions:
  - Grokability Snipe-IT < 8.8.1 (Fixed in 8.8.1)

Strictly read-only passive version compliance check via supplied version (`--version`),
local project/inventory inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
requests to `/login`, `/`, and `/api/v1/version`.
Does NOT send spoofed HTTP authentication headers, attempt login, or inject CSS payloads.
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


TARGET_CVES: List[str] = ["CVE-2026-156125", "CVE-2026-156144"]
PRIMARY_CVE = "CVE-2026-156125"
CVSS_SCORE = 9.3
FIXED_VERSION = "8.8.1"
FIXED_TUPLE = (8, 8, 1)


def parse_snipe_it_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Snipe-IT semantic version string into (major, minor, patch).
    Examples:
      - '8.8.0' -> (8, 8, 0)
      - 'v8.7.5-pre' -> (8, 7, 5)
      - 'Snipe-IT version v8.8.0 - build 16000' -> (8, 8, 0)
      - 'Version v8.8.1 build 16200' -> (8, 8, 1)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for k in ("snipe_it_version", "app_version", "version"):
                val = str(data.get(k, "")).strip()
                if val:
                    m_v = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", val, re.IGNORECASE)
                    if m_v:
                        return (int(m_v.group(1)), int(m_v.group(2)), int(m_v.group(3)))
    except Exception:
        pass

    patterns = [
        r"snipe-?it\s+(?:version\s+)?v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?",
        r"(?:version|release|app_version)\s*[:=>\'\"\s]+v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?",
        r"[\"'](?:snipe_it_version|app_version|version)[\"']\s*:\s*[\"']v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?[\"']",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_snipe_it_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Snipe-IT version tuple against CVE-2026-156125 and CVE-2026-156144.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    if ver < FIXED_TUPLE:
        return (
            True,
            FIXED_VERSION,
            (
                f"Snipe-IT {disp} (< {FIXED_VERSION}) is vulnerable to {', '.join(TARGET_CVES)} "
                f"(CVSS v4.0: {CVSS_SCORE}); fixed in {FIXED_VERSION}."
            ),
        )
    return (
        False,
        FIXED_VERSION,
        f"Snipe-IT {disp} is patched (>= {FIXED_VERSION}) against {', '.join(TARGET_CVES)}.",
    )


class SnipeItAuthBypassAuditPlugin(BasePlugin):
    name = "snipe_it_auth_bypass_cve_2026_156125_audit"
    description = (
        "Passive version compliance check for Grokability Snipe-IT remote-user auth bypass "
        "and CSS sanitizer bypass vulnerabilities (CVE-2026-156125, CVE-2026-156144, CVSS 9.3)"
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
                if any(tok in s for tok in ("snipe", "http", "https", "nginx", "apache")):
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
            "version.json",
            "composer.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "docker-compose.yml",
            os.path.join("config", "version.php"),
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

            if re.search(
                r"(?:login_remote_user_header_name|LOGIN_REMOTE_USER_HEADER)\s*[:=]\s*['\"]?HTTP_",
                content,
                re.IGNORECASE,
            ):
                indicators["remote_user_http_prefix"] = "detected"
                evidence.append(f"Config indicator in {fname}: HTTP_-prefixed remote user header configured")

            if found_parsed is None:
                parsed = parse_snipe_it_version(content)
                if parsed:
                    found_parsed = parsed
                    evidence.append(
                        f"Snipe-IT version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
                    )

        return found_parsed, evidence, indicators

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
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        snipe_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/login", "/", "/api/v1/version"):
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
                headers: Dict[str, str] = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(131072).decode("utf-8", errors="ignore")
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

                headers_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
                combined = f"{headers_blob}\n{body}"
                if "snipe-it" in combined.lower() or "snipeit" in combined.lower():
                    snipe_detected = True
                    parsed = parse_snipe_it_version(combined)
                    if parsed:
                        evidence.append(f"Extracted Snipe-IT version from {url}")
                        return parsed, True, True, evidence

        return None, service_responsive, snipe_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("snipe_it_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        snipe_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_snipe_it_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, snipe_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if snipe_detected:
                finding = (
                    "Snipe-IT web interface detected, but exact version was not disclosed passively. "
                    "Verify in Admin > Settings or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Snipe-IT version metadata observed."
            else:
                finding = "Could not passively determine Snipe-IT version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if snipe_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify Snipe-IT version and upgrade to {FIXED_VERSION} or later. "
                    "Avoid configuring `login_remote_user_header_name` with untrusted client-supplied headers."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_snipe_it_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(TARGET_CVES),
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Snipe-IT immediately to version {fixed} or later. "
                    "Ensure reverse-proxy remote-user headers are strictly stripped from external requests "
                    "and disable remote-user header login if unused."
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
        description="Snipe-IT Remote-User Auth Bypass & CSS Sanitizer Compliance Audit (CVE-2026-156125)"
    )
    parser.add_argument("--target", required=True, help="Target Snipe-IT URL, hostname/IP, or local project directory")
    parser.add_argument("--version", dest="snipe_it_version", help="Override detected Snipe-IT version (e.g. 8.8.0)")
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local Snipe-IT directory/manifest")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.snipe_it_version:
        opts["snipe_it_version"] = args.snipe_it_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(SnipeItAuthBypassAuditPlugin(args.target, opts).run_audit())
