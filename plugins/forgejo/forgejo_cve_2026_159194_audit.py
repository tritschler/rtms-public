#!/usr/bin/env python3
"""
RTMS Audit Plugin — Forgejo Pull Request Base Ref Workflow Execution Audit
Target CVE:
  - CVE-2026-159194 (CVSS v3.1: 9.9, Critical — Exploited in the Wild Dec 2026):
    Forgejo before 15.0.15 and 16.x / 17.x before 17.0.5 allows execution of an
    attacker-supplied workflow with a `pull_request_target` event (with access to
    repository secrets) because a pull request can be created with an unintended
    Git reference as a base branch.

Affected & Patched Versions:
  - Forgejo < 15.0.15       -> Patched in 15.0.15
  - Forgejo 16.x            -> Upgrade to 17.0.5 or later
  - Forgejo 17.0.0 - 17.0.4 -> Patched in 17.0.5

Strictly read-only passive version compliance check via supplied version (`--version`),
local Forgejo installation/configuration inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/api/v1/version`, `/user/login`, and `/`
(default ports 3000, 443, 80, 8443).
Does NOT create pull requests, authenticate, or trigger workflows.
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


TARGET_CVE = "CVE-2026-159194"
CVSS_SCORE = 9.9
DEFAULT_PORTS = (3000, 443, 80, 8443)


def parse_forgejo_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Forgejo version string into (major, minor, patch).
    Examples:
      - '15.0.14' -> (15, 0, 14)
      - 'v17.0.4' -> (17, 0, 4)
      - '{"version":"15.0.14+gitea-1.22.0"}' -> (15, 0, 14)
      - 'codeberg.org/forgejo/forgejo:17.0.5' -> (17, 0, 5)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("forgejo_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
    except Exception:
        pass

    patterns = [
        r'"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:[+\-][0-9A-Za-z._-]+)?"',
        r"Forgejo\s+Version\s*:\s*v?(\d+)\.(\d+)\.(\d+)",
        r"(?:forgejo/forgejo|forgejo)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[+\-][0-9A-Za-z._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_forgejo_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Forgejo version tuple against CVE-2026-159194.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < (15, 0, 15):
        return (
            True,
            "15.0.15",
            (
                f"Forgejo {disp} (< 15.0.15) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, pull_request_target workflow execution via "
                f"unintended base Git ref; actively exploited in the wild); upgrade to 15.0.15 or 17.0.5+."
            ),
        )

    if ver < (16, 0, 0):
        return (
            False,
            "15.0.15",
            f"Forgejo {disp} is patched (>= 15.0.15) against {TARGET_CVE}.",
        )

    if ver < (17, 0, 5):
        return (
            True,
            "17.0.5",
            (
                f"Forgejo {disp} (16.x / 17.x < 17.0.5) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, pull_request_target workflow execution via "
                f"unintended base Git ref; actively exploited in the wild); upgrade to 17.0.5 or later."
            ),
        )

    return (
        False,
        "17.0.5",
        f"Forgejo {disp} is patched (>= 17.0.5) against {TARGET_CVE}.",
    )


def _extract_forgejo_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"^\s*\[actions\]\s*$", content, re.IGNORECASE | re.MULTILINE):
        m_en = re.search(r"^\s*ENABLED\s*=\s*(true|false)\b", content, re.IGNORECASE | re.MULTILINE)
        if m_en:
            indicators["actions_enabled"] = m_en.group(1).lower()
    if re.search(r"FORGEJO__ACTIONS__ENABLED\s*[:=]\s*(true|false)", content, re.IGNORECASE):
        m_env = re.search(
            r"FORGEJO__ACTIONS__ENABLED\s*[:=]\s*(true|false)", content, re.IGNORECASE
        )
        if m_env:
            indicators["actions_enabled"] = m_env.group(1).lower()
    return indicators


class ForgejoWorkflowAuditPlugin(BasePlugin):
    name = "forgejo_cve_2026_159194_audit"
    description = (
        "Passive version compliance check for Forgejo pull_request_target base-ref "
        "workflow execution vulnerability (CVE-2026-159194, CVSS 9.9)"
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
                if any(tok in str(v).lower() for tok in ("forgejo", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str
    ) -> Tuple[Optional[Tuple[int, int, int]], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[Tuple[int, int, int]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, indicators, evidence

        candidate_files = (
            "VERSION",
            "app.ini",
            os.path.join("conf", "app.ini"),
            os.path.join("custom", "conf", "app.ini"),
            "docker-compose.yml",
            "docker-compose.yaml",
            "package.json",
            "go.mod",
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

            indicators.update(_extract_forgejo_indicators(content))

            if fname == "package.json" and "forgejo" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_forgejo_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"Forgejo version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
                "https"
                if (use_https is True or (use_https is None and port in (443, 8443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:3000"]
        if use_https is False:
            return [f"http://{host}:3000", f"http://{host}"]
        return [f"https://{host}", f"http://{host}:3000", f"http://{host}", f"https://{host}:3000"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        forgejo_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            api_ver: Optional[Tuple[int, int, int]] = None
            api_url = ""
            for path in ("/user/login", "/", "/api/v1/version"):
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
                resp_headers = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        resp_headers = str(getattr(resp, "headers", "")).lower()
                        body = resp.read(131072).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    resp_headers = str(getattr(e, "headers", "")).lower()
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                low = body.lower()
                if "forgejo" in low or "forgejo" in resp_headers:
                    forgejo_detected = True

                parsed = parse_forgejo_version(body)
                if path == "/api/v1/version" and parsed is not None:
                    # Forgejo major versions are >= 7 (7.x through 17.x+), whereas Gitea is 1.x.
                    if forgejo_detected or parsed[0] >= 7:
                        forgejo_detected = True
                        evidence.append(f"Extracted Forgejo version from passive GET {url}")
                        return parsed, True, True, indicators, evidence
                    api_ver = parsed
                    api_url = url
                elif forgejo_detected and parsed is not None:
                    evidence.append(f"Extracted Forgejo version from passive GET {url}")
                    return parsed, True, True, indicators, evidence

            if forgejo_detected and api_ver is not None:
                evidence.append(f"Extracted Forgejo version from passive GET {api_url}")
                return api_ver, True, True, indicators, evidence

        return None, service_responsive, forgejo_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("forgejo_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        forgejo_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_forgejo_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, forgejo_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if forgejo_detected:
                finding = (
                    "Forgejo instance detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local installation via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Forgejo version metadata observed."
            else:
                finding = "Could not passively determine Forgejo version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if forgejo_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Upgrade Forgejo immediately to 15.0.15, 17.0.5, or later, and audit "
                    "recent pull_request_target workflow runs and repository secrets."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_forgejo_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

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
                    f"Upgrade Forgejo immediately to {fixed} or later. "
                    "Audit recent pull_request_target workflow executions and rotate "
                    "any repository secrets that could have been exposed."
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
        description="Forgejo Pull Request Base-Ref Workflow Compliance Audit (CVE-2026-159194)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Forgejo URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="forgejo_version",
        help="Override detected Forgejo version (e.g. 15.0.14)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 443/3000/80)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Forgejo installation or config directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.forgejo_version:
        opts["forgejo_version"] = args.forgejo_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ForgejoWorkflowAuditPlugin(args.target, opts).run_audit())
