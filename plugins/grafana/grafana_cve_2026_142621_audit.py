#!/usr/bin/env python3
"""
RTMS Audit Plugin — Grafana SQL Expressions Memory Corruption RCE Audit
Target CVE:
  - CVE-2026-142621 (CVSS v4.0: 9.2, Critical): A race condition in Grafana's
    SQL expressions feature could corrupt memory in the Grafana server, enabling
    a server crash or arbitrary code execution as the Grafana process.
    SQL expressions are enabled by default starting in Grafana 13.1.0; earlier
    12.x/13.0.x versions are vulnerable when the `sqlExpressions` feature toggle
    is enabled.

Affected & Patched Versions:
  - Grafana 12.0.0 – 12.4.17 -> Patched in 12.4.18
  - Grafana 13.0.0 – 13.0.15 -> Patched in 13.0.16
  - Grafana 13.1.0 – 13.1.12 -> Patched in 13.1.13
  - Grafana 13.2.0 – 13.2.8  -> Patched in 13.2.9
  - Grafana 13.3.0 – 13.3.3  -> Patched in 13.3.4
  - Grafana 13.4.0           -> Patched in 13.4.1

Strictly read-only passive version compliance check via supplied version (`--version`),
local Grafana installation/configuration inspection (`--project-dir`), or
non-intrusive HTTP/HTTPS `GET` requests to `/api/health`, `/api/frontend/settings`,
`/login`, and `/` (default port 3000).
Does NOT execute SQL expressions, submit queries, or authenticate.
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


TARGET_CVE = "CVE-2026-142621"
CVSS_SCORE = 9.2
DEFAULT_PORTS = (3000, 443, 80, 8443)

FIXED_BY_BRANCH: Dict[Tuple[int, int], Tuple[Tuple[int, int, int], str]] = {
    (12, 4): ((12, 4, 18), "12.4.18"),
    (13, 0): ((13, 0, 16), "13.0.16"),
    (13, 1): ((13, 1, 13), "13.1.13"),
    (13, 2): ((13, 2, 9), "13.2.9"),
    (13, 3): ((13, 3, 4), "13.3.4"),
    (13, 4): ((13, 4, 1), "13.4.1"),
}


def parse_grafana_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Grafana version string into (major, minor, patch).
    Examples:
      - '13.1.10' -> (13, 1, 10)
      - 'v12.4.17' -> (12, 4, 17)
      - '{"database":"ok","version":"13.2.8"}' -> (13, 2, 8)
      - 'grafana/grafana:13.4.0' -> (13, 4, 0)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("grafana_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
            build_info = data.get("buildInfo")
            if isinstance(build_info, dict):
                val = str(build_info.get("version", "")).strip()
                m_bi = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val)
                if m_bi:
                    return (int(m_bi.group(1)), int(m_bi.group(2)), int(m_bi.group(3)))
    except Exception:
        pass

    patterns = [
        r'"buildInfo"\s*:\s*\{[^}]*"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)',
        r'"version"\s*:\s*"v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.]+)?"',
        r"(?:grafana/grafana(?:-enterprise)?|grafana)[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.+]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_grafana_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a Grafana version tuple against CVE-2026-142621.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver < (12, 0, 0):
        return (
            False,
            "12.4.18",
            f"Grafana {disp} is below 12.0.0 and does not include the SQL expressions feature.",
        )

    if (12, 0, 0) <= ver < (12, 4, 0):
        return (
            True,
            "12.4.18",
            (
                f"Grafana {disp} (legacy 12.x branch) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, SQL expressions memory corruption RCE when "
                f"sqlExpressions toggle is enabled); upgrade to 12.4.18 or later."
            ),
        )

    branch_entry = FIXED_BY_BRANCH.get((major, minor))
    if branch_entry is not None:
        fixed_tuple, fixed_str = branch_entry
        if ver < fixed_tuple:
            default_note = (
                "sqlExpressions enabled by default"
                if ver >= (13, 1, 0)
                else "vulnerable when sqlExpressions toggle is enabled"
            )
            return (
                True,
                fixed_str,
                (
                    f"Grafana {disp} (< {fixed_str}) is vulnerable to {TARGET_CVE} "
                    f"(CVSS v4.0: {CVSS_SCORE}, {default_note}); fixed in {fixed_str}."
                ),
            )
        return (
            False,
            fixed_str,
            f"Grafana {disp} is patched (>= {fixed_str}) against {TARGET_CVE}.",
        )

    return (
        False,
        "13.4.1",
        f"Grafana {disp} is on a newer/unaffected release line (>= 13.4.1) for {TARGET_CVE}.",
    )


def _extract_sql_expressions_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        m = re.match(r"^(?:enable|GF_FEATURE_TOGGLES_ENABLE)\s*[:=]\s*(.+)$", stripped, re.IGNORECASE)
        if m:
            val = m.group(1).strip()
            if "sqlexpressions" in val.lower():
                indicators["sqlExpressions"] = val
        m_dis = re.search(r"sqlExpressions\s*=\s*(true|false)", stripped, re.IGNORECASE)
        if m_dis:
            indicators["sqlExpressions"] = m_dis.group(1).lower()
    if re.search(r"^\s*\[auth\.anonymous\]\s*$", content, re.IGNORECASE | re.MULTILINE):
        if re.search(r"^\s*enabled\s*=\s*true\b", content, re.IGNORECASE | re.MULTILINE):
            indicators["anonymous_auth"] = "enabled"
    return indicators


class GrafanaSqlExpressionsAuditPlugin(BasePlugin):
    name = "grafana_cve_2026_142621_audit"
    description = (
        "Passive version compliance check for Grafana SQL expressions race condition "
        "memory corruption RCE vulnerability (CVE-2026-142621, CVSS 9.2)"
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
                if any(tok in str(v).lower() for tok in ("grafana", "http", "https")):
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
            "package.json",
            "grafana.ini",
            os.path.join("conf", "defaults.ini"),
            os.path.join("conf", "custom.ini"),
            "docker-compose.yml",
            "docker-compose.yaml",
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

            indicators.update(_extract_sql_expressions_indicators(content))

            if fname == "package.json" and "grafana" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_grafana_version(content)
                if parsed:
                    parsed_ver = parsed
                    evidence.append(
                        f"Grafana version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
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
        return [f"http://{host}:3000", f"https://{host}", f"http://{host}", f"https://{host}:3000"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        grafana_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api/health", "/api/frontend/settings", "/login", "/"):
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

                low = body.lower()
                if (
                    "grafana" in low
                    or "grafanabootdata" in low
                    or (path == "/api/health" and '"database"' in low and '"version"' in low)
                ):
                    grafana_detected = True
                    if '"sqlexpressions"' in low:
                        indicators["sqlExpressions"] = "present_in_settings"
                    parsed = parse_grafana_version(body)
                    if parsed:
                        evidence.append(f"Extracted Grafana version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, grafana_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("grafana_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        grafana_detected = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_grafana_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, grafana_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if grafana_detected:
                finding = (
                    "Grafana instance detected, but exact version was not passively disclosed. "
                    "Supply `--version` or inspect local installation via `--project-dir`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Grafana version metadata observed."
            else:
                finding = "Could not passively determine Grafana version."

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if grafana_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Upgrade Grafana to 12.4.18, 13.0.16, 13.1.13, 13.2.9, 13.3.4, or 13.4.1+ "
                    "(or disable the `sqlExpressions` feature toggle as a temporary mitigation)."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = evaluate_grafana_version(*parsed)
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
                    f"Upgrade Grafana immediately to {fixed} or later. "
                    "If immediate patching is not possible, disable the `sqlExpressions` "
                    "feature toggle in `grafana.ini` and restrict anonymous Viewer access."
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
        description="Grafana SQL Expressions RCE Compliance Audit (CVE-2026-142621)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Grafana URL, hostname/IP, or local installation directory",
    )
    parser.add_argument(
        "--version",
        dest="grafana_version",
        help="Override detected Grafana version (e.g. 13.1.10)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port (default probes 3000/443/80)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Grafana installation or config directory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.grafana_version:
        opts["grafana_version"] = args.grafana_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(GrafanaSqlExpressionsAuditPlugin(args.target, opts).run_audit())
