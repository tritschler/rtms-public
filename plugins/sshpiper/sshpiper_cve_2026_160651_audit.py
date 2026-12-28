#!/usr/bin/env python3
"""
RTMS Audit Plugin — sshpiper Authentication Bypass Compliance Audit
Target CVE:
  - CVE-2026-160651 (CVSS v4.0: 10.0, Critical):
    sshpiper before 1.6.4 contains an authentication bypass vulnerability in the
    kubernetes and yaml plugins, whose TestPassword() functions return true
    without configured htpasswd or authorized_keys. Unauthenticated remote attackers
    connecting with a matching username can log in with any password and reach
    upstream hosts or pods using stored keys, secrets or pods/exec access.

Affected & Patched Versions:
  - sshpiper < 1.6.4 -> Patched in 1.6.4+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), passive SSH server
greeting banner read (default ports 2222, 22), or non-intrusive HTTP/HTTPS `GET`
requests to `/metrics`, `/healthz`, `/version`, and `/sbom.json` (ports 8080, 9090, 443, 80).
Does NOT attempt SSH login, brute-force credentials, or modify files.
"""

import argparse
import json
import os
import re
import socket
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


TARGET_CVE = "CVE-2026-160651"
CVSS_SCORE = 10.0
DEFAULT_SSH_PORTS = (2222, 22)
DEFAULT_HTTP_PORTS = (8080, 9090, 443, 80)
DEFAULT_PORTS = DEFAULT_SSH_PORTS + DEFAULT_HTTP_PORTS

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_VERSION: SemVer = (1, 6, 4, ())
FIXED_VERSION_STR = "1.6.4"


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


def parse_sshpiper_version(text: str) -> Optional[SemVer]:
    """
    Parse an sshpiper version string from go.mod, Docker Compose, Helm Chart,
    CycloneDX/SPDX SBOM, Prometheus metrics, SSH banner, or CLI input.
    Examples:
      - '1.6.3' -> (1, 6, 3, ())
      - 'v1.6.4' -> (1, 6, 4, ())
      - 'github.com/tg123/sshpiper v1.6.2' -> (1, 6, 2, ())
      - 'image: farmer1992/sshpiperd:v1.6.3' -> (1, 6, 3, ())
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
                        if "sshpiper" in name_val or "sshpiper" in purl_val:
                            parsed = _parse_semver_str(str(item.get("version", "")))
                            if parsed is not None:
                                return parsed
            for key in ("sshpiper_version", "appVersion", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "sshpiper" in clean.lower()):
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"pkg:golang/github\.com/tg123/sshpiper@v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"github\.com/tg123/sshpiper(?:/v\d+)?\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"(?:farmer1992/sshpiperd|tg123/sshpiper|ghcr\.io/tg123/sshpiper|sshpiperd?)\s*[:=@/ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r'appVersion\s*:\s*["\']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["\']?',
        r"SSHPIPER_(?:TAG|VERSION)\s*[:=]\s*[\"']?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)[\"']?",
        r"SSH-2\.0-sshpiper[_/-]?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            if pat.startswith("appVersion") and "sshpiper" not in clean.lower():
                continue
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_sshpiper_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate an sshpiper SemVer tuple against CVE-2026-160651 (< 1.6.4).
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_VERSION) < 0:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"sshpiper {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, TestPassword() authentication bypass in "
                f"kubernetes and yaml plugins when htpasswd or authorized_keys are unconfigured); "
                f"upgrade sshpiper to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"sshpiper {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_sshpiper_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"\b(kubernetes|kube|yaml)\b", content, re.IGNORECASE) and "sshpiper" in content.lower():
        indicators["sshpiper_plugin_reference_detected"] = "true"
    if re.search(r"authorized_keys|htpasswd", content, re.IGNORECASE):
        indicators["explicit_auth_material_referenced"] = "true"
    return indicators


class SshpiperAuditPlugin(BasePlugin):
    name = "sshpiper_cve_2026_160651_audit"
    description = (
        "Passive version compliance check for sshpiper kubernetes and yaml plugin "
        "authentication bypass vulnerability (CVE-2026-160651, CVSS 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "sshpiper Authentication Bypass Audit (CVE-2026-160651)",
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
                if any(tok in str(v).lower() for tok in ("sshpiper", "ssh", "http", "https", "metrics")):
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
                indicators.update(_extract_sshpiper_indicators(content))
                if "sshpiper" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_sshpiper_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"sshpiper version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "go.mod",
            "Chart.yaml",
            "values.yaml",
            "docker-compose.yml",
            "docker-compose.yaml",
            "sshpiperd.yaml",
            "sshpiperd.yml",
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

            indicators.update(_extract_sshpiper_indicators(content))

            if fname != "VERSION" and "sshpiper" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_sshpiper_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"sshpiper version extracted from {fname}: {format_semver(parsed)}"
                    )

        return parsed_ver, indicators, evidence

    def _probe_ssh_banner(
        self, target: str, timeout: int, port: Optional[int]
    ) -> Tuple[Optional[SemVer], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        sshpiper_detected = False

        if target.startswith(("http://", "https://")):
            return None, False, False, evidence

        host = target.strip().split("/", 1)[0].split(":", 1)[0]
        ports_to_check = (port,) if port is not None else DEFAULT_SSH_PORTS

        for p in ports_to_check:
            try:
                with socket.create_connection((host, p), timeout=timeout) as sock:
                    service_responsive = True
                    sock.settimeout(timeout)
                    banner_bytes = sock.recv(512)
                    banner = banner_bytes.decode("utf-8", errors="ignore").strip()
                    if banner:
                        evidence.append(f"Passive SSH banner on {host}:{p}: {banner[:120]}")
                        if "sshpiper" in banner.lower():
                            sshpiper_detected = True
                            parsed = parse_sshpiper_version(banner)
                            if parsed is not None:
                                return parsed, True, True, evidence
            except Exception as e:
                evidence.append(f"Passive SSH banner read on {host}:{p} failed: {e}")

        return None, service_responsive, sshpiper_detected, evidence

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
        return [f"http://{host}:8080", f"http://{host}:9090", f"https://{host}", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        sshpiper_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/metrics", "/healthz", "/version", "/sbom.json"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/plain,*/*",
                    },
                )
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(131072).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                if "sshpiper" in body.lower():
                    sshpiper_detected = True

                indicators.update(_extract_sshpiper_indicators(body))

                if sshpiper_detected:
                    parsed = parse_sshpiper_version(body)
                    if parsed is not None:
                        evidence.append(f"Extracted sshpiper version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, sshpiper_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("sshpiper_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        sshpiper_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_sshpiper_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            if not self.target.startswith(("http://", "https://")) and (
                port is None or port in DEFAULT_SSH_PORTS
            ):
                parsed, ssh_resp, ssh_det, ssh_ev = self._probe_ssh_banner(
                    self.target, timeout, port
                )
                service_responsive = service_responsive or ssh_resp
                sshpiper_detected = sshpiper_detected or ssh_det
                evidence.extend(ssh_ev)

            if parsed is None:
                parsed, http_resp, http_det, indicators, http_ev = self._probe_http_endpoints(
                    self.target, timeout, port, use_https
                )
                service_responsive = service_responsive or http_resp
                sshpiper_detected = sshpiper_detected or http_det
                evidence.extend(http_ev)

        if not parsed:
            finding = (
                "sshpiper instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local manifests via `--project-dir`."
                if sshpiper_detected
                else (
                    "Target endpoint responsive, but no sshpiper version metadata observed."
                    if service_responsive
                    else "Could not passively determine sshpiper version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if sshpiper_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade sshpiper to {FIXED_VERSION_STR}+ and ensure explicit "
                    "htpasswd or authorized_keys controls are configured."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_sshpiper_version(parsed)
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
                    f"Upgrade sshpiper immediately to {fixed} or later, and enforce explicit "
                    "htpasswd or authorized_keys authentication in kubernetes/yaml plugins."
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
        description="sshpiper Authentication Bypass Compliance Audit (CVE-2026-160651)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target sshpiper hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="sshpiper_version",
        help="Override detected sshpiper version (e.g. 1.6.3)",
    )
    parser.add_argument("--port", type=int, help="Optional SSH or HTTP/metrics port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local sshpiper deployment directory or manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.sshpiper_version:
        opts["sshpiper_version"] = args.sshpiper_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(SshpiperAuditPlugin(args.target, opts).run_audit())
