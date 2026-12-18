#!/usr/bin/env python3
"""
RTMS Audit Plugin — PHP December 2026 Multi-CVE Critical Compliance Audit
Target CVEs (5 Critical CVEs, CVSS v4.0: 9.2–9.3):
  - CVE-2026-151070 (CVSS v4.0: 9.3, Critical): MySQL native driver (mysqlnd) string
    escaping bypass with the gb18030 charset leading to SQL injection.
  - CVE-2026-150630 (CVSS v4.0: 9.2, Critical): PHP Apache module (apache2handler)
    memory corruption after an included script is aborted.
  - CVE-2026-151113 (CVSS v4.0: 9.2, Critical): PHP Apache module (apache2handler)
    use-after-free during internal redirects.
  - CVE-2026-150691 (CVSS v4.0: 9.2, Critical): OPcache JIT memory corruption in
    shared memory after a compiling process is terminated.
  - CVE-2026-128988 (CVSS v4.0: 9.2, Critical): Shell escaping bypass with legacy
    multibyte charsets leading to command injection.

Affected Versions (all 5 CVEs):
  - PHP < 8.2.37 (including 8.2.0–8.2.36 and EOL branches < 8.2.0) -> Patched: 8.2.37+
  - PHP 8.3.x < 8.3.38 (8.3.0–8.3.37) -> Patched: 8.3.38+
  - PHP 8.4.x < 8.4.29 (8.4.0–8.4.28) -> Patched: 8.4.29+
  - PHP 8.5.x < 8.5.14 (8.5.0–8.5.13) -> Patched: 8.5.14+
  - PHP 8.6.x < 8.6.1  (8.6.0)        -> Patched: 8.6.1+

Strictly read-only passive version compliance check via supplied version (`--version`),
local project/container manifest scan (`--project-dir`), or non-intrusive HTTP/HTTPS
header inspection (`X-Powered-By`, `Server`).
Does NOT trigger internal redirects, SQL queries, shell execution, or memory corruption.
"""

import argparse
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


PHP_DEC2026_CVES: List[str] = [
    "CVE-2026-151070",
    "CVE-2026-150630",
    "CVE-2026-151113",
    "CVE-2026-150691",
    "CVE-2026-128988",
]

# (major, minor) -> minimum patched (major, minor, patch)
FIXED_VERSIONS: Dict[Tuple[int, int], Tuple[int, int, int]] = {
    (8, 2): (8, 2, 37),
    (8, 3): (8, 3, 38),
    (8, 4): (8, 4, 29),
    (8, 5): (8, 5, 14),
    (8, 6): (8, 6, 1),
}

MAX_CVSS = 9.3


def parse_php_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a PHP version string from headers, CLI output, or container manifests
    into (major, minor, patch).
    Examples:
      - '8.4.28' -> (8, 4, 28)
      - 'PHP/8.3.37' -> (8, 3, 37)
      - 'PHP 8.6.0 (cli) (built: Nov 20 2026)' -> (8, 6, 0)
      - 'FROM php:8.5.13-apache' -> (8, 5, 13)
      - 'PHP/8.2.37-1+ubuntu24.04.1' -> (8, 2, 37)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"\bPHP[/\s:_-]+v?(\d+)\.(\d+)\.(\d+)(?:[-._+~][0-9a-zA-Z.+~-]*)?",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-._+~][0-9a-zA-Z.+~-]*)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_php_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate PHP version (major, minor, patch) against the 5 December 2026 critical CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    branch = (major, minor)

    if branch in FIXED_VERSIONS:
        fixed = FIXED_VERSIONS[branch]
        fixed_str = f"{fixed[0]}.{fixed[1]}.{fixed[2]}"
        if ver < fixed:
            return (
                True,
                list(PHP_DEC2026_CVES),
                MAX_CVSS,
                fixed_str,
                (
                    f"PHP {disp} (< {fixed_str}) is vulnerable to the December 2026 critical advisory "
                    f"({', '.join(PHP_DEC2026_CVES)}; max CVSS v4.0: {MAX_CVSS})."
                ),
            )
        return (
            False,
            [],
            0.0,
            fixed_str,
            f"PHP {disp} is patched (>= {fixed_str}) against all 5 December 2026 critical CVEs.",
        )

    if ver < (8, 2, 0):
        return (
            True,
            list(PHP_DEC2026_CVES),
            MAX_CVSS,
            "8.2.37+ / 8.3.38+ / 8.4.29+ / 8.5.14+ / 8.6.1+",
            (
                f"PHP {disp} is an unsupported EOL branch (< 8.2.37) affected by the December 2026 "
                f"critical advisory ({', '.join(PHP_DEC2026_CVES)}; max CVSS v4.0: {MAX_CVSS})."
            ),
        )

    return (
        False,
        [],
        0.0,
        "8.6.1+",
        f"PHP {disp} is on a newer branch (>= 8.7.0) not listed as affected by the December 2026 advisory.",
    )


class PhpCoreDec2026AuditPlugin(BasePlugin):
    name = "php_core_cve_2026_151070_audit"
    description = (
        "Passive version compliance check for PHP December 2026 multi-CVE critical vulnerabilities "
        "(CVE-2026-151070, CVE-2026-150630, CVE-2026-151113, CVE-2026-150691, CVE-2026-128988; CVSS 9.3)"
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
            "cve": "CVE-2026-151070",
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
            return bool(ports & {80, 443, 8080, 8443, 8000, 9000}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 8080, 8443, 8000, 9000):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("http", "php", "apache", "nginx", "litespeed")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[str], List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        found_version: Optional[str] = None

        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, indicators

        candidate_files = (
            "Dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
            ".php-version",
            "php.ini",
            "composer.json",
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

            if "apache" in content.lower() and fname in (
                "Dockerfile",
                "docker-compose.yml",
                "docker-compose.yaml",
                "compose.yml",
                "compose.yaml",
            ):
                indicators["sapi_hint"] = "apache2handler"
                evidence.append(f"Apache SAPI indicator observed in {fname}.")

            if fname == "php.ini":
                m_jit = re.search(
                    r"^\s*opcache\.jit\s*=\s*([^\r\n;#]+)", content, re.IGNORECASE | re.MULTILINE
                )
                if m_jit:
                    indicators["opcache_jit"] = m_jit.group(1).strip()
                    evidence.append(f"Config indicator in php.ini: opcache.jit = {indicators['opcache_jit']}")

            if not found_version:
                if fname == ".php-version":
                    parsed = parse_php_version(content.strip())
                else:
                    parsed = parse_php_version(content)
                if parsed:
                    found_version = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"PHP version extracted from {fname}: {found_version}")

        return found_version, evidence, indicators

    def _build_candidate_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip()
        if clean.startswith(("http://", "https://")):
            return [clean.rstrip("/") + "/"]

        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}/"]

        if use_https is True:
            return [f"https://{host}/"]
        if use_https is False:
            return [f"http://{host}/"]

        return [f"https://{host}/", f"http://{host}/"]

    def _probe_http_headers(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[str], bool, List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        urls = self._build_candidate_urls(target, port, use_https)
        for url in urls:
            for method in ("HEAD", "GET"):
                req = urllib.request.Request(
                    url,
                    method=method,
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                except Exception as e:
                    evidence.append(f"Passive {method} {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                powered_hdr = headers.get("x-powered-by", "")
                if server_hdr:
                    evidence.append(f"{url} Server: {server_hdr}")
                    if "apache" in server_hdr.lower():
                        indicators["sapi_hint"] = "apache2handler"
                if powered_hdr:
                    evidence.append(f"{url} X-Powered-By: {powered_hdr}")

                for hdr_val in (powered_hdr, server_hdr):
                    parsed = parse_php_version(hdr_val)
                    if parsed:
                        return f"{parsed[0]}.{parsed[1]}.{parsed[2]}", True, evidence, indicators

                # If HEAD already succeeded and returned headers, avoid duplicate GET unless headers were empty
                if server_hdr or powered_hdr:
                    break

        return None, service_responsive, evidence, indicators

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("php_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, service_responsive, probe_ev, indicators = self._probe_http_headers(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not raw_version:
            finding = (
                "HTTP/HTTPS endpoint is responsive, but PHP version is hidden (e.g., expose_php=Off). "
                "Verify version locally via `php -v` or pass `--version`."
                if service_responsive
                else "Could not passively determine PHP version."
            )
            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PHP_DEC2026_CVES),
                "severity": "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Verify installed PHP version (`php -v`) and upgrade to >= 8.2.37, 8.3.38, "
                    "8.4.29, 8.5.14, or 8.6.1."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        parsed = parse_php_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PHP_DEC2026_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized PHP version format: '{raw_version}'.",
                "remediation": (
                    "Verify PHP version and upgrade to >= 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1."
                ),
                "evidence": evidence,
            }

        vuln, matched_cves, max_cvss, fixed, reason = evaluate_php_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade PHP immediately to version {fixed} or later. "
                    "Prefer server-side prepared statements in PDO/MySQLi, verify locale/charset handling, "
                    "and disable `expose_php` in production."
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
            "cve": list(PHP_DEC2026_CVES),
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
        description=(
            "PHP December 2026 Multi-CVE Critical Compliance Audit "
            "(CVE-2026-151070 / 150630 / 151113 / 150691 / 128988)"
        )
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname/IP, or local project directory"
    )
    parser.add_argument(
        "--version", dest="php_version", help="Override detected PHP version string (e.g. 8.4.28)"
    )
    parser.add_argument("--port", type=int, help="Optional target HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing Dockerfile, compose files, php.ini, or .php-version",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.php_version:
        opts["php_version"] = args.php_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PhpCoreDec2026AuditPlugin(args.target, opts).run_audit())
