#!/usr/bin/env python3
"""
RTMS Audit Plugin — Canonical LXD Multi-CVE Host Escape & Isolation Bypass Compliance Audit
Target CVEs (9 Critical CVEs, CVSS v3.1: 9.9):
  - CVE-2026-153047: Improper authorization in OVN network configuration allowing IP/BGP hijacking.
  - CVE-2026-153056: Improper authorization & race conditions in restricted project validation.
  - CVE-2026-153034: OS command injection in xtables firewall rule teardown.
  - CVE-2026-153051: Improper privilege management & symlink following in disk/idmap handling.
  - CVE-2026-153050: Improper authorization in network device (NIC) handling.
  - CVE-2026-127164: Missing authorization in unrestricted profile propagation to restricted projects.
  - CVE-2026-153033: Incorrect permission assignment in migration rsync receiver.
  - CVE-2026-153054: Path traversal, symlink following, and race conditions in imports/migrations.
  - CVE-2026-153053: Improper auth, authorization & cert validation bypassing project isolation.

Affected & Patched Branches:
  - 4.0.x LTS: < 4.0.18 (Fixed in 4.0.18+)
  - 5.0.x LTS: < 5.0.14 (Fixed in 5.0.14+)
  - 5.21.x LTS: < 5.21.12 (Fixed in 5.21.12+)
  - 6.10.x: < 6.10.4 (Fixed in 6.10.4+)

Strictly read-only passive version compliance check via supplied version (`--version`),
local configuration/manifest inspection (`--project-dir`), or non-intrusive HTTPS `GET /1.0`
on the LXD REST API (default port 8443) extracting `environment.server_version`.
Does NOT modify profiles, instances, networks, or trigger migrations.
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


LXD_HOST_ESCAPE_CVES: List[str] = [
    "CVE-2026-153047",
    "CVE-2026-153056",
    "CVE-2026-153034",
    "CVE-2026-153051",
    "CVE-2026-153050",
    "CVE-2026-127164",
    "CVE-2026-153033",
    "CVE-2026-153054",
    "CVE-2026-153053",
]
MAX_CVSS = 9.9


def parse_lxd_host_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Canonical LXD version string into (major, minor, patch).
    Examples:
      - '5.0.13' -> (5, 0, 13)
      - '5.21.12' -> (5, 21, 12)
      - '6.10.3' -> (6, 10, 3)
      - '{"environment": {"server_version": "5.21.11"}}' -> (5, 21, 11)
    """
    if not text:
        return None
    clean = text.strip()
    patterns = [
        r'"server_version"\s*:\s*"v?(\d+)\.(\d+)(?:\.(\d+))?(?:-[A-Za-z0-9.]+)?"',
        r'(?:lxd|canonical/lxd)[^0-9\r\n]{1,20}v?(\d+)\.(\d+)(?:\.(\d+))?',
        r'^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-._+][0-9a-zA-Z.-]+)?\s*$',
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def evaluate_lxd_host_version(
    major: int, minor: int, patch: int
) -> Tuple[bool, str, str]:
    """
    Evaluate Canonical LXD version against the 9 December 2026 critical CVEs.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"

    if major == 4 and minor == 0:
        if ver < (4, 0, 18):
            return (
                True,
                "4.0.18",
                f"Canonical LXD {disp} (< 4.0.18 LTS) is vulnerable to {len(LXD_HOST_ESCAPE_CVES)} critical CVEs (CVSS {MAX_CVSS}).",
            )
        return (False, "4.0.18", f"Canonical LXD {disp} is patched (>= 4.0.18 LTS).")

    if major == 5 and minor == 0:
        if ver < (5, 0, 14):
            return (
                True,
                "5.0.14",
                f"Canonical LXD {disp} (< 5.0.14 LTS) is vulnerable to {len(LXD_HOST_ESCAPE_CVES)} critical CVEs (CVSS {MAX_CVSS}).",
            )
        return (False, "5.0.14", f"Canonical LXD {disp} is patched (>= 5.0.14 LTS).")

    if major == 5 and minor == 21:
        if ver < (5, 21, 12):
            return (
                True,
                "5.21.12",
                f"Canonical LXD {disp} (< 5.21.12 LTS) is vulnerable to {len(LXD_HOST_ESCAPE_CVES)} critical CVEs (CVSS {MAX_CVSS}).",
            )
        return (False, "5.21.12", f"Canonical LXD {disp} is patched (>= 5.21.12 LTS).")

    if major == 6 and minor == 10:
        if ver < (6, 10, 4):
            return (
                True,
                "6.10.4",
                f"Canonical LXD {disp} (< 6.10.4) is vulnerable to {len(LXD_HOST_ESCAPE_CVES)} critical CVEs (CVSS {MAX_CVSS}).",
            )
        return (False, "6.10.4", f"Canonical LXD {disp} is patched (>= 6.10.4).")

    if (4, 1, 0) <= ver < (5, 21, 12) or (6, 0, 0) <= ver < (6, 10, 4):
        target_fix = "5.21.12" if major == 5 else ("4.0.18" if major == 4 else "6.10.4")
        return (
            True,
            target_fix,
            (
                f"Canonical LXD {disp} is on an unpatched/intermediate release below {target_fix} "
                f"and exposed to {len(LXD_HOST_ESCAPE_CVES)} critical CVEs (CVSS {MAX_CVSS})."
            ),
        )

    return (
        False,
        "4.0.18 / 5.0.14 / 5.21.12 / 6.10.4",
        f"Canonical LXD {disp} is outside affected branches (>= patched release line).",
    )


class CanonicalLxdHostEscapeAuditPlugin(BasePlugin):
    name = "canonical_lxd_host_escape_cve_2026_153047_audit"
    description = (
        "Passive version compliance check for Canonical LXD 9-CVE host privilege escalation, "
        "OVN hijacking, and project isolation bypass flaws (CVE-2026-153047..153056, CVSS 9.9)"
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
            "cve": "CVE-2026-153047",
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
            return bool(ports & {8443, 443}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (8443, 443):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("lxd", "canonical", "https")):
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
            "lxd-1.0.json",
            "snap.yaml",
            "lxd.yaml",
            "preseed.yaml",
            "docker-compose.yml",
            "Dockerfile",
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

            low = content.lower()
            if "restricted: true" in low or 'restricted: "true"' in low:
                indicators["restricted_projects"] = "configured"
            if "ovn" in low:
                indicators["ovn_networking"] = "configured"

            if found_parsed is None:
                parsed = parse_lxd_host_version(content)
                if parsed:
                    found_parsed = parsed
                    evidence.append(f"LXD version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}")

        return found_parsed, evidence, indicators

    def _build_base_url(self, target: str, port: Optional[int]) -> str:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return clean
        host = clean.split("/", 1)[0]
        p = port if port is not None else 8443
        return f"https://{host}" if ":" in host else f"https://{host}:{p}"

    def _probe_lxd_api(
        self, target: str, timeout: int, port: Optional[int]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        base = self._build_base_url(target, port)
        url = f"{base}/1.0"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                service_responsive = True
                body = resp.read(65536).decode("utf-8", errors="ignore")
                parsed = parse_lxd_host_version(body)
                if parsed:
                    evidence.append(f"server_version extracted from {url}: {parsed[0]}.{parsed[1]}.{parsed[2]}")
                    return parsed, True, evidence
        except urllib.error.HTTPError as e:
            service_responsive = True
            evidence.append(f"HTTPS GET {url} returned HTTP {e.code}")
        except Exception as e:
            evidence.append(f"HTTPS GET {url} failed: {e}")

        return None, service_responsive, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        raw_version = self.options.get("lxd_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_lxd_host_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, probe_ev = self._probe_lxd_api(self.target, timeout, port)
            evidence.extend(probe_ev)

        if not parsed:
            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(LXD_HOST_ESCAPE_CVES),
                "severity": "INFO",
                "service_responsive": service_responsive,
                "finding": "Could not passively determine Canonical LXD server version.",
                "remediation": (
                    "Check installed LXD version (`lxd --version` or `snap list lxd`) and upgrade to "
                    "4.0.18+, 5.0.14+, 5.21.12+, or 6.10.4+."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_lxd_host_version(*parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(LXD_HOST_ESCAPE_CVES),
                "severity": "CRITICAL",
                "cvss": MAX_CVSS,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Canonical LXD immediately to {fixed} or later. "
                    "Audit multi-tenant restricted project profiles, OVN network configurations, and host-mapped devices."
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
            "cve": list(LXD_HOST_ESCAPE_CVES),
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
            "Canonical LXD 9-CVE Host Escape & Isolation Bypass Compliance Audit "
            "(CVE-2026-153047..153056 / CVE-2026-127164)"
        )
    )
    parser.add_argument("--target", required=True, help="Target LXD host/URL or local config directory")
    parser.add_argument("--version", dest="lxd_version", help="Override detected LXD version (e.g. 5.21.11)")
    parser.add_argument("--port", type=int, help="Optional target HTTPS API port (default 8443)")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with LXD manifests")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.lxd_version:
        opts["lxd_version"] = args.lxd_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(CanonicalLxdHostEscapeAuditPlugin(args.target, opts).run_audit())
