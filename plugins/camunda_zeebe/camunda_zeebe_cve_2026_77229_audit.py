#!/usr/bin/env python3
"""
RTMS Audit Plugin — Camunda 8 Zeebe Cluster Transport Deserialization Audit
Target CVE:
  - CVE-2026-77229 (CVSS v4.0: 9.2, Critical): Camunda 8.9.0 before 8.9.18 and
    8.10.0-alpha4 through 8.10.0-alpha5 contain an insecure deserialization
    vulnerability in the Zeebe cluster transport (`Namespaces.BASIC` registering
    Kryo's `JavaSerializer` for Guava `Maps.immutableEntry`), allowing unauthenticated
    attackers able to reach cluster transport ports to execute arbitrary code.

Affected & Patched Versions:
  - Camunda 8.9.0 – 8.9.17          -> Patched in 8.9.18
  - Camunda 8.10.0-alpha4 – alpha5  -> Patched in 8.10.0

Strictly read-only passive version compliance check via supplied version (`--version`),
local Camunda/Zeebe build or config inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET` requests to `/actuator/info`, `/v2/status`, `/v2/topology`, `/login`, and `/`.
Does NOT connect to Zeebe cluster gossip/Raft ports or send serialized objects.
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


TARGET_CVE = "CVE-2026-77229"
CVSS_SCORE = 9.2
DEFAULT_PORTS = (8080, 9600, 8081, 443, 80)


def parse_camunda_zeebe_version(text: str) -> Optional[Tuple[int, int, int, Optional[int]]]:
    """
    Parse a Camunda 8 / Zeebe version string into (major, minor, patch, alpha_num).
    For GA releases, alpha_num is None.
    Examples:
      - '8.9.17' -> (8, 9, 17, None)
      - '8.9.18' -> (8, 9, 18, None)
      - '8.10.0-alpha5' -> (8, 10, 0, 5)
      - '{"build":{"version":"8.9.12"}}' -> (8, 9, 12, None)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            candidates = [
                data.get("camunda_version"),
                data.get("zeebe_version"),
                data.get("version"),
            ]
            if isinstance(data.get("build"), dict):
                candidates.append(data["build"].get("version"))
            if isinstance(data.get("app"), dict):
                candidates.append(data["app"].get("version"))
            for val in candidates:
                if val:
                    m_json = re.search(r"\b(8)\.(\d+)\.(\d+)(?:-alpha(\d+))?\b", str(val), re.IGNORECASE)
                    if m_json:
                        alpha = int(m_json.group(4)) if m_json.group(4) is not None else None
                        return (int(m_json.group(1)), int(m_json.group(2)), int(m_json.group(3)), alpha)
    except Exception:
        pass

    patterns = [
        r'"version"\s*:\s*"(8\.\d+\.\d+(?:-alpha\d+)?)"',
        r"(?:camunda|zeebe)[^0-9\r\n]{0,35}v?(8\.\d+\.\d+(?:-alpha\d+)?)",
        r"^\s*v?(8\.\d+\.\d+(?:-alpha\d+)?)\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            m_ver = re.match(r"^(8)\.(\d+)\.(\d+)(?:-alpha(\d+))?$", m.group(1), re.IGNORECASE)
            if m_ver:
                alpha = int(m_ver.group(4)) if m_ver.group(4) is not None else None
                return (int(m_ver.group(1)), int(m_ver.group(2)), int(m_ver.group(3)), alpha)
    return None


def format_camunda_version(major: int, minor: int, patch: int, alpha: Optional[int]) -> str:
    base = f"{major}.{minor}.{patch}"
    return f"{base}-alpha{alpha}" if alpha is not None else base


def evaluate_camunda_zeebe_version(
    major: int, minor: int, patch: int, alpha: Optional[int] = None
) -> Tuple[bool, str, str]:
    """
    Evaluate a Camunda 8 version tuple against CVE-2026-77229.
    Affected:
      - 8.9.0 <= version < 8.9.18 (excluding pre-release alphas before 8.9.0 GA if any, though 8.9.0 GA..8.9.17 are affected)
      - 8.10.0-alpha4 through 8.10.0-alpha5
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_camunda_version(major, minor, patch, alpha)

    if major == 8 and minor == 9:
        if alpha is None and 0 <= patch < 18:
            return (
                True,
                "8.9.18",
                (
                    f"Camunda {disp} (8.9.0 before 8.9.18) is vulnerable to {TARGET_CVE} "
                    f"(CVSS v4.0: {CVSS_SCORE}, Zeebe cluster transport Kryo JavaSerializer "
                    f"insecure deserialization); fixed in 8.9.18."
                ),
            )
        return (
            False,
            "8.9.18",
            f"Camunda {disp} is patched (>= 8.9.18) against {TARGET_CVE}.",
        )

    if major == 8 and minor == 10 and patch == 0 and alpha in (4, 5):
        return (
            True,
            "8.10.0",
            (
                f"Camunda {disp} (8.10.0-alpha4 through 8.10.0-alpha5) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, Zeebe cluster transport insecure deserialization); "
                f"fixed in 8.10.0 (and 8.10.0-alpha6+)."
            ),
        )

    return (
        False,
        "8.9.18",
        f"Camunda {disp} is not within the affected 8.9.0–8.9.17 or 8.10.0-alpha4/alpha5 ranges for {TARGET_CVE}.",
    )


class CamundaZeebeTransportAuditPlugin(BasePlugin):
    name = "camunda_zeebe_cve_2026_77229_audit"
    description = (
        "Passive version compliance check for Camunda 8 Zeebe cluster transport "
        "insecure deserialization vulnerability (CVE-2026-77229, CVSS 9.2)"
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
            return bool(ports & set(DEFAULT_PORTS)) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in DEFAULT_PORTS:
                        return True
                except (ValueError, TypeError):
                    pass
                if any(tok in str(v).lower() for tok in ("camunda", "zeebe", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int, Optional[int]]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "application.yaml",
            "application.yml",
            "application.properties",
            "docker-compose.yml",
            "docker-compose.yaml",
            "version.txt",
            "inventory.json",
            "inventory.yml",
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

            if fname not in ("version.txt", "inventory.json", "inventory.yml"):
                if "camunda" not in content.lower() and "zeebe" not in content.lower():
                    continue

            parsed = parse_camunda_zeebe_version(content)
            if parsed:
                evidence.append(
                    f"Camunda/Zeebe version extracted from {fname}: {format_camunda_version(*parsed)}"
                )
                return parsed, evidence
        return None, evidence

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
            return [f"https://{host}", f"https://{host}:8080"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}:9600", f"http://{host}"]
        return [
            f"http://{host}:8080",
            f"http://{host}:9600",
            f"https://{host}",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int, Optional[int]]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        camunda_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/actuator/info", "/v2/status", "/v2/topology", "/login", "/"):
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
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                low = body.lower()
                if "camunda" in low or "zeebe" in low:
                    camunda_detected = True
                    parsed = parse_camunda_zeebe_version(body)
                    if parsed:
                        evidence.append(f"Extracted Camunda version from passive GET {url}")
                        return parsed, True, True, evidence

        return None, service_responsive, camunda_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("camunda_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        camunda_detected = False
        parsed: Optional[Tuple[int, int, int, Optional[int]]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_camunda_zeebe_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, camunda_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if camunda_detected:
                finding = (
                    "Camunda 8 / Zeebe detected, but exact version was not passively disclosed. "
                    "Verify version via `/actuator/info` or supply `--version`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Camunda 8 version metadata observed."
            else:
                finding = "Could not passively determine Camunda 8 version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if camunda_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Verify Camunda 8 version and upgrade affected 8.9.x deployments to 8.9.18+ "
                    "(or 8.10.0-alpha4/alpha5 to 8.10.0+). Restrict Zeebe cluster transport ports to trusted nodes."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_camunda_zeebe_version(*parsed)
        ver_display = format_camunda_version(*parsed)

        if vuln:
            return {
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
                    f"Upgrade Camunda 8 immediately to version {fixed} or later. "
                    "Firewall Zeebe internal cluster transport / gossip / Raft ports so untrusted hosts cannot reach them."
                ),
                "evidence": evidence,
            }

        return {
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Camunda 8 Zeebe Cluster Transport Deserialization Audit (CVE-2026-77229)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Camunda/Zeebe URL, hostname/IP, or local project directory",
    )
    parser.add_argument(
        "--version",
        dest="camunda_version",
        help="Override detected Camunda 8 version (e.g. 8.9.17 or 8.10.0-alpha5)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 8080/9600)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Camunda/Zeebe project or config directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.camunda_version:
        opts["camunda_version"] = args.camunda_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(CamundaZeebeTransportAuditPlugin(args.target, opts).run_audit())
