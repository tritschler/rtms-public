#!/usr/bin/env python3
"""
RTMS Audit Plugin — MIT Kerberos 5 (krb5 / kadmind) Password-Change Memory Safety Audit
Target CVE:
  - CVE-2026-155441 (CVSS v3.1: 9.9, Critical): In MIT krb5 (Kerberos 5) 1.22.4,
    an authenticated attacker can cause kadmind to free an invalid pointer during
    a password-change request.

Affected & Patched Versions:
  - MIT krb5 1.22.4 (Fixed in 1.22.5)
  - Versions prior to 1.22.4 are not affected by this 1.22.4 regression.

Strictly read-only passive version compliance check via supplied krb5 version (`--version`),
local configuration/package inventory inspection (`--project-dir`), or non-intrusive
TCP reachability check on Kerberos / kadmind / kpasswd ports (749, 464, 88).
Does NOT send Kerberos RPC payloads, password-change packets, or alter KDC state.
"""

import argparse
import json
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


TARGET_CVE = "CVE-2026-155441"
CVSS_SCORE = 9.9
FIXED_VERSION = "1.22.5"
AFFECTED_VERSION = (1, 22, 4)
KERBEROS_PORTS = (749, 464, 88)


def _parse_ver_tuple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_krb5_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an MIT krb5 version string into (major, minor, patch).
    Examples:
      - '1.22.4' -> (1, 22, 4)
      - 'krb5-1.22.4' -> (1, 22, 4)
      - 'MIT krb5 release 1.22.5' -> (1, 22, 5)
      - 'krb5-admin-server 1.22.4-1' -> (1, 22, 4)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in ("krb5_version", "kerberos_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    vt = _parse_ver_tuple(val)
                    if vt:
                        return vt
    except Exception:
        pass

    patterns = [
        r"(?:mit\s+krb5|kerberos\s*5|krb5(?:-admin-server|-kdc|-server|-libs)?)\s*(?:release|version|:|-|\s)\s*v?(\d+\.\d+(?:\.\d+)?)",
        r"[\"'](?:krb5_version|kerberos_version)[\"']\s*:\s*[\"']v?(\d+\.\d+(?:\.\d+)?)[\"']",
        r"^\s*v?(\d+\.\d+\.\d+)(?:[-_+.~][0-9a-zA-Z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            vt = _parse_ver_tuple(m.group(1))
            if vt:
                return vt

    return None


def evaluate_krb5_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate an MIT krb5 version tuple against CVE-2026-155441.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if ver == AFFECTED_VERSION:
        return (
            True,
            FIXED_VERSION,
            (
                f"MIT krb5 {disp} is affected by {TARGET_CVE} (CVSS v3.1: {CVSS_SCORE}), "
                f"an invalid pointer free in kadmind during password-change requests (fixed in {FIXED_VERSION})."
            ),
        )
    if ver > AFFECTED_VERSION:
        return (
            False,
            FIXED_VERSION,
            f"MIT krb5 {disp} is patched (>= {FIXED_VERSION}) against {TARGET_CVE}.",
        )
    return (
        False,
        FIXED_VERSION,
        (
            f"MIT krb5 {disp} (< 1.22.4) is not affected by the 1.22.4 regression {TARGET_CVE}; "
            f"maintaining current supported releases ({FIXED_VERSION}+) is recommended."
        ),
    )


class MitKrb5AuditPlugin(BasePlugin):
    name = "mit_krb5_cve_2026_155441_audit"
    description = (
        "Passive version compliance check for MIT Kerberos 5 (krb5 / kadmind) "
        "password-change vulnerability (CVE-2026-155441, CVSS 9.9)"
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
            return bool(ports & set(KERBEROS_PORTS)) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in KERBEROS_PORTS:
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("kerberos", "krb5", "kadmind", "kpasswd")):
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
            "krb5.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "sbom.json",
            "dpkg-query.txt",
            "rpm-qa.txt",
            "krb5-version",
            "version.txt",
            "krb5.conf",
            "kdc.conf",
            "kadm5.acl",
            "Dockerfile",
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

            if fname in ("kdc.conf", "kadm5.acl") or re.search(
                r"\b(?:kadmind_port|kpasswd_port|admin_server)\b", content, re.IGNORECASE
            ):
                indicators["kadmind_service"] = "configured"
                evidence.append(f"Config indicator in {fname}: kadmind/kpasswd configuration present")

            if found_parsed is None:
                parsed = parse_krb5_version(content)
                if parsed:
                    found_parsed = parsed
                    evidence.append(
                        f"MIT krb5 version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
                    )

        return found_parsed, evidence, indicators

    def _extract_host(self, target: str) -> str:
        clean = target.strip()
        if "://" in clean:
            clean = clean.split("://", 1)[1]
        clean = clean.split("/", 1)[0]
        if ":" in clean and not clean.startswith("["):
            clean = clean.split(":", 1)[0]
        return clean.strip("[]")

    def _probe_kerberos_ports(self, target: str, timeout: int) -> Tuple[List[int], List[str]]:
        evidence: List[str] = []
        open_ports: List[int] = []
        host = self._extract_host(target)
        if not host:
            return open_ports, evidence

        custom_port = self.options.get("port")
        ports_to_check = [int(custom_port)] if custom_port is not None else list(KERBEROS_PORTS)
        for port in ports_to_check:
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    open_ports.append(port)
                    evidence.append(f"Passive TCP connect succeeded on {host}:{port}")
            except Exception as e:
                evidence.append(f"Passive TCP connect to {host}:{port} failed: {e}")
        return open_ports, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 4))
        raw_version = self.options.get("krb5_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed: Optional[Tuple[int, int, int]] = None
        open_ports: List[int] = []

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_krb5_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            open_ports, probe_ev = self._probe_kerberos_ports(self.target, timeout)
            evidence.extend(probe_ev)

        if not parsed:
            if open_ports:
                finding = (
                    f"Kerberos/kadmind TCP port(s) {open_ports} reachable on {self.target}, "
                    "but MIT krb5 does not emit an unauthenticated version banner passively. "
                    "Supply `--version` (e.g. from `krb5-config --version`) or `--project-dir` to confirm compliance."
                )
            elif raw_version:
                finding = f"Unrecognized MIT krb5 version format: '{raw_version}'."
            else:
                finding = "Could not passively determine MIT krb5 version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if open_ports else "INFO",
                "open_ports": open_ports,
                "finding": finding,
                "remediation": (
                    f"Verify installed MIT krb5 package version (`krb5-config --version` or OS package manager) "
                    f"and upgrade from 1.22.4 to {FIXED_VERSION} or later if affected."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_krb5_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade MIT krb5 immediately to version {fixed} or apply vendor security updates, "
                    "then restart the `kadmind` service. Restrict TCP/UDP ports 749 and 464 to trusted administrative hosts."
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
            "cve": TARGET_CVE,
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
        description="MIT Kerberos 5 (krb5 / kadmind) Password-Change Compliance Audit (CVE-2026-155441)"
    )
    parser.add_argument("--target", required=True, help="Target KDC/kadmind host, IP, or local inventory directory")
    parser.add_argument("--version", dest="krb5_version", help="Override detected MIT krb5 version (e.g. 1.22.4)")
    parser.add_argument("--port", type=int, help="Optional Kerberos/kadmind TCP port to check")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with krb5 manifests/configs")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.krb5_version:
        opts["krb5_version"] = args.krb5_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(MitKrb5AuditPlugin(args.target, opts).run_audit())
