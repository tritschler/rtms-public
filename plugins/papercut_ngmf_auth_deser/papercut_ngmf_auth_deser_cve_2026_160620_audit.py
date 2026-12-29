#!/usr/bin/env python3
"""
RTMS Audit Plugin — PaperCut NG/MF Username Normalization & Deserialization Audit
Target CVEs:
  - CVE-2026-160620 (CVSS v4.0: 9.2, Critical):
    PaperCut MF/NG determines a user's access rights from a normalized form of their
    username rather than from the authenticated account, allowing privilege escalation
    by registering a username that normalizes to an administrator identity.
  - CVE-2026-160619 (CVSS v4.0: 9.2, Critical):
    Under certain circumstances, a PaperCut MF device integration deserializes untrusted
    data, allowing arbitrary code execution with application server privileges.

Affected & Patched Versions:
  - PaperCut NG/MF < 25.0.15 (including 24.x and earlier EOL branches) -> Patched in 25.0.15+
  - PaperCut NG/MF 26.0.0 to < 26.0.8 -> Patched in 26.0.8+

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/manifest/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` requests to `/app`, `/user`, `/admin`, `/api/health`, `/version`, and `/`
(default ports 9192, 9191, 443, 8443, 80).
Does NOT register users, interact with device integrations, or modify server state.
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


TARGET_CVES: List[str] = ["CVE-2026-160620", "CVE-2026-160619"]
CVSS_SCORE = 9.2
DEFAULT_PORTS = (9192, 9191, 443, 8443, 80)

FIXED_25: Tuple[int, int, int] = (25, 0, 15)
FIXED_26: Tuple[int, int, int] = (26, 0, 8)
FIXED_25_STR = "25.0.15"
FIXED_26_STR = "26.0.8"


def parse_papercut_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a PaperCut NG/MF version string into (major, minor, patch).
    Examples:
      - '26.0.7' -> (26, 0, 7)
      - 'PaperCut MF 25.0.14 (Build 73100)' -> (25, 0, 14)
      - '{"applicationVersion": "26.0.8"}' -> (26, 0, 8)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("papercut_version", "applicationVersion", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "papercut" in clean.lower()):
                    m_json = re.match(r"^v?(\d{2})\.(\d+)\.(\d+)", val)
                    if m_json:
                        return (int(m_json.group(1)), int(m_json.group(2)), int(m_json.group(3)))
    except Exception:
        pass

    patterns = [
        r"papercut_?version\s*[:=]\s*[\"']?v?(\d{2})\.(\d+)\.(\d+)",
        r"papercut(?:\s+(?:ng|mf|ng/mf|application\s+server))?[\s/:_-]+v?(\d{2})\.(\d+)\.(\d+)",
        r'["\'](?:papercut_?version|applicationVersion|version)["\']\s*:\s*["\']v?(\d{2})\.(\d+)\.(\d+)',
        r"papercut[^\n]{0,60}[?&]v=(\d{2})\.(\d+)\.(\d+)",
        r"^\s*v?(\d{2})\.(\d+)\.(\d+)(?:[\s._-].*)?$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_papercut_version(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate a PaperCut NG/MF version tuple against CVE-2026-160620 and CVE-2026-160619.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if version < FIXED_25:
        fixed = f"{FIXED_25_STR} (or {FIXED_26_STR}+)"
        eol_note = (
            " (24.x and earlier branches are EOL without patches)"
            if version[0] <= 24
            else ""
        )
        return (
            True,
            fixed,
            (
                f"PaperCut NG/MF {ver_str} (< {FIXED_25_STR}) is vulnerable to "
                f"CVE-2026-160620 and CVE-2026-160619 (username normalization privilege escalation "
                f"and device integration deserialization){eol_note}; upgrade to {fixed}."
            ),
        )

    if (26, 0, 0) <= version < FIXED_26:
        return (
            True,
            FIXED_26_STR,
            (
                f"PaperCut NG/MF {ver_str} (< {FIXED_26_STR}) is vulnerable to "
                f"CVE-2026-160620 and CVE-2026-160619 (username normalization privilege escalation "
                f"and device integration deserialization); upgrade to {FIXED_26_STR} or later."
            ),
        )

    fixed_disp = FIXED_26_STR if version >= (26, 0, 0) else FIXED_25_STR
    return (
        False,
        fixed_disp,
        f"PaperCut NG/MF {ver_str} is patched (>= {fixed_disp}) against CVE-2026-160620 and CVE-2026-160619.",
    )


def _extract_papercut_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"papercut\s+(?:mf|ng)", content, re.IGNORECASE):
        indicators["papercut_edition_detected"] = "true"
    if re.search(r"device\s+integration|find-me|web\s+print", content, re.IGNORECASE):
        indicators["device_integration_referenced"] = "true"
    return indicators


class PaperCutNGMFAuthDeserAuditPlugin(BasePlugin):
    name = "papercut_ngmf_auth_deser_cve_2026_160620_audit"
    description = (
        "Passive version compliance check for PaperCut NG/MF username normalization "
        "privilege escalation and device integration deserialization (CVE-2026-160620 / "
        "CVE-2026-160619, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "PaperCut NG/MF Auth Normalization & Deserialization Audit (CVE-2026-160620)",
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
                if any(tok in str(v).lower() for tok in ("papercut", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
    ) -> Tuple[Optional[Tuple[int, int, int]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int]] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
                indicators.update(_extract_papercut_indicators(content))
                if "papercut" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_papercut_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"PaperCut NG/MF version extracted from {os.path.basename(path_str)}: "
                            f"{parsed_ver[0]}.{parsed_ver[1]}.{parsed_ver[2]}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "server.properties",
            "application.properties",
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

            indicators.update(_extract_papercut_indicators(content))
            if fname != "VERSION" and "papercut" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_papercut_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"PaperCut NG/MF version extracted from {fname}: "
                        f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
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
                "http"
                if (use_https is False or (use_https is None and port in (80, 9191)))
                else "https"
            )
            return [f"{scheme}://{host}:{port}"]
        return [
            f"https://{host}:9192",
            f"http://{host}:9191",
            f"https://{host}",
            f"http://{host}",
        ]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        papercut_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/app", "/user", "/admin", "/api/health", "/version", "/"):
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
                if "papercut" in combined.lower():
                    papercut_detected = True

                indicators.update(_extract_papercut_indicators(combined))

                if papercut_detected:
                    parsed = parse_papercut_version(combined)
                    if parsed is not None:
                        evidence.append(f"Extracted PaperCut NG/MF version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, papercut_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("papercut_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        papercut_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_papercut_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, papercut_detected, indicators, http_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(http_ev)

        if not parsed:
            finding = (
                "PaperCut NG/MF instance detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local deployment files via `--project-dir`."
                if papercut_detected
                else (
                    "Target endpoint responsive, but no PaperCut NG/MF version metadata observed."
                    if service_responsive
                    else "Could not passively determine PaperCut NG/MF version."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(TARGET_CVES),
                "severity": "MEDIUM" if papercut_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Upgrade PaperCut NG/MF to {FIXED_25_STR}+ (25.x) or {FIXED_26_STR}+ (26.x)."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_papercut_version(parsed)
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
                    f"Upgrade PaperCut NG/MF immediately to {FIXED_25_STR}+ (25.x branch) or "
                    f"{FIXED_26_STR}+ (26.x branch). Unsupported 24.x and earlier releases must "
                    "migrate to a patched branch."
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
        description="PaperCut NG/MF Auth Normalization & Deserialization Audit (CVE-2026-160620 / CVE-2026-160619)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target PaperCut NG/MF hostname/IP, URL, or local deployment directory",
    )
    parser.add_argument(
        "--version",
        dest="papercut_version",
        help="Override detected PaperCut NG/MF version (e.g. 26.0.7)",
    )
    parser.add_argument("--port", type=int, help="Optional PaperCut NG/MF HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local PaperCut deployment directory or properties/manifest file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.papercut_version:
        opts["papercut_version"] = args.papercut_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PaperCutNGMFAuthDeserAuditPlugin(args.target, opts).run_audit())
