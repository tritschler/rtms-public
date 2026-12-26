#!/usr/bin/env python3
"""
RTMS Audit Plugin — jackc/pgx PostgreSQL Driver TLS Validation Audit
Target CVE:
  - CVE-2026-160082 (CVSS v4.0: 9.1, Critical):
    jackc pgx 5.0.0 before 5.14.0 contains an improper certificate host validation
    vulnerability in configTLS() in pgconn/config.go when sslmode=verify-ca is used
    without a root certificate. Network attackers holding any publicly trusted
    certificate can impersonate the PostgreSQL server to capture client passwords
    and read or alter query traffic.

Affected & Patched Versions:
  - jackc/pgx 5.0.0 - 5.13.x (< 5.14.0) -> Patched in 5.14.0

Strictly read-only passive version compliance check via supplied version (`--version`),
local Go module/SBOM/binary inspection (`--project-dir`), or non-intrusive HTTP/HTTPS
`GET` inspection of `/sbom.json`, `/metrics`, `/debug/buildinfo`, and `/version`
(default ports 443, 8080, 80, 8443, 9090).
Does NOT connect to PostgreSQL databases, execute binaries, or modify files.
"""

import argparse
import json
import os
import re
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


TARGET_CVE = "CVE-2026-160082"
CVSS_SCORE = 9.1
DEFAULT_PORTS = (443, 8080, 80, 8443, 9090)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
MIN_AFFECTED: SemVer = (5, 0, 0, ())
FIXED_VERSION: SemVer = (5, 14, 0, ())
FIXED_VERSION_STR = "5.14.0"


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


def parse_pgx_version(text: str) -> Optional[SemVer]:
    """
    Parse a jackc/pgx version string from go.mod, go.sum, SBOM, Go buildinfo, or CLI input.
    Examples:
      - '5.13.0' -> (5, 13, 0, ())
      - 'v5.14.0' -> (5, 14, 0, ())
      - 'github.com/jackc/pgx/v5 v5.9.1' -> (5, 9, 1, ())
      - 'pkg:golang/github.com/jackc/pgx/v5@v5.7.2' -> (5, 7, 2, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("pgx_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"github\.com/jackc/pgx(?:/v\d+)?(?:/[a-z0-9_/-]+)?[\s@]+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r'"(?:pgx_version|version)"\s*:\s*"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r"\bpgx(?:/v\d+)?\s*[:=@ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_pgx_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate a jackc/pgx SemVer tuple against CVE-2026-160082.
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, MIN_AFFECTED) < 0:
        return (
            False,
            FIXED_VERSION_STR,
            f"jackc/pgx {disp} is below 5.0.0 and is outside the CVE-2026-160082 affected range (5.0.0–< 5.14.0).",
        )

    if compare_semver(ver, FIXED_VERSION) < 0:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"jackc/pgx {disp} (5.0.0 to < 5.14.0) is vulnerable to CVE-2026-160082 "
                f"(CVSS v4.0: {CVSS_SCORE}, improper TLS certificate host validation in "
                f"pgconn/config.go when sslmode=verify-ca lacks a root certificate); "
                f"upgrade github.com/jackc/pgx/v5 to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"jackc/pgx {disp} is patched (>= {FIXED_VERSION_STR}) against CVE-2026-160082.",
    )


def _extract_pgx_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"sslmode\s*=\s*verify-ca", content, re.IGNORECASE):
        indicators["sslmode_verify_ca_detected"] = "true"
        if not re.search(r"sslrootcert\s*=", content, re.IGNORECASE):
            indicators["sslrootcert_missing_in_config"] = "true"
    return indicators


class PgxAuditPlugin(BasePlugin):
    name = "pgx_cve_2026_160082_audit"
    description = (
        "Passive version compliance check for jackc/pgx Go PostgreSQL driver TLS "
        "certificate validation vulnerability (CVE-2026-160082, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "jackc/pgx TLS Certificate Validation Audit (CVE-2026-160082)",
            "description": "Passive version compliance check for jackc/pgx Go PostgreSQL driver TLS certificate validation vulnerability (CVE-2026-160082, CVSS 9.1)",
            "severity": "CRITICAL",
            "cve": "CVE-2026-160082",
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
                if any(tok in str(v).lower() for tok in ("pgx", "go", "sbom", "metrics", "http", "https")):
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
                with open(path_str, "rb") as f:
                    raw = f.read(16777216)
                text = raw.decode("utf-8", errors="ignore")
                indicators.update(_extract_pgx_indicators(text))
                parsed_ver = parse_pgx_version(text)
                if parsed_ver is not None:
                    evidence.append(
                        f"jackc/pgx version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                    )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "go.mod",
            "go.sum",
            "go.work",
            os.path.join("vendor", "modules.txt"),
            "sbom.json",
            "bom.json",
            "cyclonedx.json",
            "spdx.json",
            "inventory.json",
            "inventory.yml",
            "Dockerfile",
            ".env",
            "config.yaml",
            "config.yml",
        )
        for rel_name in candidate_files:
            fpath = os.path.join(path_str, rel_name)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(524288)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {rel_name}: {e}")
                continue

            indicators.update(_extract_pgx_indicators(content))

            if "pgx" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_pgx_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"jackc/pgx version extracted from {rel_name}: {format_semver(parsed)}"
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
            return [f"https://{host}", f"https://{host}:8443"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}"]
        return [f"https://{host}", f"http://{host}:8080", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        pgx_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/sbom.json", "/debug/buildinfo", "/metrics", "/version"):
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
                        body = resp.read(262144).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                if "github.com/jackc/pgx" in body.lower():
                    pgx_detected = True
                    parsed = parse_pgx_version(body)
                    if parsed is not None:
                        evidence.append(f"Extracted jackc/pgx version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, pgx_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("pgx_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        pgx_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_pgx_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, pgx_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "jackc/pgx module reference detected, but exact version could not be parsed."
                if pgx_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no jackc/pgx SBOM or Go buildinfo metadata exposed. Supply `--version` or `--project-dir`."
                    if service_responsive
                    else "Could not passively determine jackc/pgx version. Supply `--version` or inspect local Go manifests via `--project-dir`."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if pgx_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": f"Upgrade github.com/jackc/pgx/v5 to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_pgx_version(parsed)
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
                "remediation": f"Upgrade github.com/jackc/pgx/v5 to {fixed} or later and ensure sslrootcert is configured when using sslmode=verify-ca.",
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
        description="jackc/pgx PostgreSQL Driver TLS Validation Compliance Audit (CVE-2026-160082)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Go project directory, compiled Go binary, SBOM file, or service URL",
    )
    parser.add_argument(
        "--version",
        dest="pgx_version",
        help="Override detected jackc/pgx version (e.g. 5.13.0)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local Go project directory, go.mod, SBOM, or Go binary path",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.pgx_version:
        opts["pgx_version"] = args.pgx_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PgxAuditPlugin(args.target, opts).run_audit())
