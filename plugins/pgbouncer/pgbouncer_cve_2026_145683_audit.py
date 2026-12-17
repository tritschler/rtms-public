#!/usr/bin/env python3
"""
RTMS Audit Plugin — PgBouncer Multi-CVE Critical Compliance Audit
Target CVEs (4 Critical CVEs, CVSS v3.1: 9.1–9.9, all fixed in PgBouncer 1.26.2+):
  - CVE-2026-145683 (CVSS v3.1: 9.9, Critical): In transaction and statement pooling mode,
    PgBouncer < 1.26.2 can release a server connection back to the pool while a client is
    still forwarding a packet, risking cross-session/cross-user SQL execution.
  - CVE-2026-145680 (CVSS v3.1: 9.8, Critical): PgBouncer < 1.26.2 accepts a SCRAM login
    with an empty password for users whose stored password is empty.
  - CVE-2026-145679 (CVSS v3.1: 9.8, Critical): In PgBouncer 1.25.0 through 1.26.1 with
    auth_type = hba and LDAP rules for non-replication connections, the wrong HBA rule is
    evaluated for replication connections.
  - CVE-2026-145678 (CVSS v3.1: 9.1, Critical): In PgBouncer 1.6.0 through 1.26.1, when
    auth_query returns a NULL password, the string "md5" is stored and accepted as valid.

Strictly read-only passive version compliance check via supplied version (`--version`),
local deployment/configuration directory inspection (`--project-dir`), or passive TCP
service detection on the PgBouncer port (default 6432).
Does NOT attempt authentication bypasses, empty-password logins, or SQL execution.
"""

import argparse
import os
import re
import socket
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


PGBOUNCER_CVES: List[str] = [
    "CVE-2026-145683",
    "CVE-2026-145680",
    "CVE-2026-145679",
    "CVE-2026-145678",
]

FIXED_VERSION = (1, 26, 2)
FIXED_VERSION_STR = "1.26.2"


def parse_pgbouncer_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a PgBouncer version string into (major, minor, patch).
    Examples:
      - '1.26.1' -> (1, 26, 1)
      - 'PgBouncer 1.25.0' -> (1, 25, 0)
      - 'edoburu/pgbouncer:v1.24.1-p0' -> (1, 24, 1)
      - 'bitnami/pgbouncer:1.26.2' -> (1, 26, 2)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"pgbouncer[^0-9\r\n]{1,25}v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-._+][0-9a-zA-Z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_pgbouncer_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate PgBouncer version (major, minor, patch) against the 4 critical CVEs.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver >= FIXED_VERSION:
        return (
            False,
            [],
            0.0,
            FIXED_VERSION_STR,
            f"PgBouncer {disp} is patched (>= {FIXED_VERSION_STR}) against CVE-2026-145683, CVE-2026-145680, CVE-2026-145679, and CVE-2026-145678.",
        )

    matched: List[str] = ["CVE-2026-145683", "CVE-2026-145680"]
    max_cvss = 9.9

    if (1, 25, 0) <= ver < FIXED_VERSION:
        matched.append("CVE-2026-145679")
    if (1, 6, 0) <= ver < FIXED_VERSION:
        matched.append("CVE-2026-145678")

    return (
        True,
        matched,
        max_cvss,
        FIXED_VERSION_STR,
        (
            f"PgBouncer {disp} (< {FIXED_VERSION_STR}) is vulnerable to {', '.join(matched)} "
            f"(max CVSS v3.1: {max_cvss})."
        ),
    )


class PgBouncerAuditPlugin(BasePlugin):
    name = "pgbouncer_cve_2026_145683_audit"
    description = (
        "Passive version compliance check for PgBouncer multi-CVE critical vulnerabilities "
        "(CVE-2026-145683, CVE-2026-145680, CVE-2026-145679, CVE-2026-145678; CVSS 9.9)"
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
            "cve": "CVE-2026-145683",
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
            return bool(ports & {6432, 5432, 5433}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (6432, 5432, 5433):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("pgbouncer", "postgres", "postgresql")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[str], List[str], Dict[str, str]]:
        evidence: List[str] = []
        config_notes: Dict[str, str] = {}
        found_version: Optional[str] = None

        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, config_notes

        candidate_files = (
            "pgbouncer.ini",
            "Dockerfile",
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
            "Chart.yaml",
            "values.yaml",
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

            if fname == "pgbouncer.ini":
                for key in ("pool_mode", "auth_type", "auth_query"):
                    m_cfg = re.search(rf"^\s*{key}\s*=\s*(.+)$", content, re.IGNORECASE | re.MULTILINE)
                    if m_cfg:
                        val = m_cfg.group(1).strip()
                        config_notes[key] = val
                        evidence.append(f"Config indicator in pgbouncer.ini: {key} = {val}")

            if not found_version:
                parsed = parse_pgbouncer_version(content)
                if parsed:
                    found_version = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"PgBouncer version extracted from {fname}: {found_version}")

        return found_version, evidence, config_notes

    def _probe_tcp_service(self, host: str, port: int, timeout: int) -> Tuple[bool, List[str]]:
        """
        Strictly passive PostgreSQL/PgBouncer SSLRequest probe on TCP port (default 6432).
        Sends the standard 8-byte PostgreSQL SSLRequest header (00 00 00 08 04 d2 16 2f)
        and inspects the single-byte capability response ('S' or 'N'). Never authenticates.
        """
        evidence: List[str] = []
        clean_host = host.strip()
        if "://" in clean_host:
            clean_host = clean_host.split("://", 1)[1]
        clean_host = clean_host.split("/", 1)[0]
        if ":" in clean_host and not clean_host.startswith("["):
            h_part, p_part = clean_host.rsplit(":", 1)
            if p_part.isdigit():
                clean_host = h_part
                port = int(p_part)

        sock = None
        try:
            sock = socket.create_connection((clean_host, port), timeout=timeout)
            sock.settimeout(timeout)
            # Standard PostgreSQL protocol v3 SSLRequest packet (non-intrusive capability check)
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            resp = sock.recv(64)
            if resp in (b"S", b"N"):
                tls_state = "TLS supported ('S')" if resp == b"S" else "TLS not enabled ('N')"
                evidence.append(
                    f"PostgreSQL wire-protocol endpoint responsive on {clean_host}:{port} ({tls_state}); "
                    "PgBouncer does not disclose its version unauthenticated."
                )
                return True, evidence
            if resp:
                evidence.append(f"TCP endpoint responsive on {clean_host}:{port} (non-standard response length {len(resp)}).")
                return True, evidence
            return False, evidence
        except Exception as e:
            evidence.append(f"Passive TCP probe {clean_host}:{port} failed: {e}")
            return False, evidence
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 6))
        port = int(self.options.get("port", 6432))
        raw_version = self.options.get("pgbouncer_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []
        config_notes: Dict[str, str] = {}
        service_responsive = False

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev, config_notes = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            service_responsive, probe_ev = self._probe_tcp_service(self.target, port, timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            finding = (
                f"PostgreSQL/PgBouncer wire-protocol service detected on port {port}, but exact PgBouncer version "
                "cannot be obtained without authentication (`SHOW VERSION` or package/container inventory)."
                if service_responsive
                else "Could not passively determine PgBouncer version."
            )
            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PGBOUNCER_CVES),
                "severity": "MEDIUM" if service_responsive else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify installed PgBouncer version (`pgbouncer --version` or `SHOW VERSION;` on admin console) "
                    f"and upgrade to PgBouncer {FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }
            if config_notes:
                res["config_indicators"] = config_notes
            return res

        parsed = parse_pgbouncer_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(PGBOUNCER_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized PgBouncer version format: '{raw_version}'.",
                "remediation": f"Verify version and upgrade PgBouncer to {FIXED_VERSION_STR} or later.",
                "evidence": evidence,
            }

        vuln, matched_cves, max_cvss, fixed, reason = evaluate_pgbouncer_version(*parsed)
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
                    f"Upgrade PgBouncer immediately to version {fixed} or later. "
                    "Review `pool_mode`, `auth_type`, `auth_file`, and `auth_query` configurations."
                ),
                "evidence": evidence,
            }
            if config_notes:
                res["config_indicators"] = config_notes
            return res

        res = {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(PGBOUNCER_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }
        if config_notes:
            res["config_indicators"] = config_notes
        return res


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="PgBouncer Multi-CVE Critical Compliance Audit (CVE-2026-145683 / 145680 / 145679 / 145678)"
    )
    parser.add_argument(
        "--target", required=True, help="Target hostname/IP, host:port, or local project directory"
    )
    parser.add_argument(
        "--version", dest="pgbouncer_version", help="Override detected version string (e.g. 1.26.1)"
    )
    parser.add_argument("--port", type=int, default=6432, help="PgBouncer TCP port (default: 6432)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing pgbouncer.ini, Dockerfile, or compose manifests",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {"port": args.port}
    if args.pgbouncer_version:
        opts["pgbouncer_version"] = args.pgbouncer_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(PgBouncerAuditPlugin(args.target, opts).run_audit())
