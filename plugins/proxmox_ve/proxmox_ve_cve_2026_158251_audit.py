#!/usr/bin/env python3
"""
RTMS Audit Plugin — Proxmox VE SDN libpve-network-api-perl Command Injection Audit
Target CVE:
  - CVE-2026-158251 (CVSS v4.0: 9.4, Critical): Proxmox VE `libpve-network-api-perl`
    before 1.6.16 contains an OS command injection vulnerability in SDN subnet
    identifier parsing, allowing principals with the `PVESDNAdmin` role to execute
    arbitrary commands as root across cluster nodes via `ifupdown2` route/SNAT lines.

Affected & Patched Versions:
  - Proxmox VE `libpve-network-api-perl` < 1.6.16 -> Patched in 1.6.16+

Strictly read-only passive compliance check via supplied package version (`--version`),
local Debian/Proxmox dpkg status or package inventory inspection (`--project-dir`),
or non-intrusive HTTPS `GET` inspection of `/api2/json/version` and `/` on port 8006.
Does NOT authenticate, create SDN subnets, or modify network configuration.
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


TARGET_CVE = "CVE-2026-158251"
CVSS_SCORE = 9.4
PACKAGE_NAME = "libpve-network-api-perl"
FIXED_VERSION = "1.6.16"
FIXED_TUPLE = (1, 6, 16)
DEFAULT_PORTS = (8006, 443)


def parse_libpve_network_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a `libpve-network-api-perl` package version string into (major, minor, patch).
    Examples:
      - '1.6.15' -> (1, 6, 15)
      - 'libpve-network-api-perl: 1.6.15' -> (1, 6, 15)
      - 'Package: libpve-network-api-perl\\n...\\nVersion: 1.6.16' -> (1, 6, 16)
      - '{"libpve-network-api-perl": "1.6.14"}' -> (1, 6, 14)
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for key in (
                "libpve-network-api-perl",
                "libpve_network_api_perl",
                "libpve_version",
                "package_version",
                "version",
            ):
                val = str(data.get(key, "")).strip()
                if val and key != "version" or (
                    key == "version" and "pve-manager" not in clean.lower() and "repoid" not in clean.lower()
                ):
                    m_json = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", val)
                    if m_json:
                        return (
                            int(m_json.group(1)),
                            int(m_json.group(2)),
                            int(m_json.group(3)),
                        )
    except Exception:
        pass

    dpkg_block = re.search(
        r"Package:\s*libpve-network-api-perl\b.*?\bVersion:\s*(\d+)\.(\d+)\.(\d+)(?:[~+\-][^\s]+)?",
        clean,
        re.IGNORECASE | re.DOTALL,
    )
    if dpkg_block:
        return (int(dpkg_block.group(1)), int(dpkg_block.group(2)), int(dpkg_block.group(3)))

    patterns = [
        r"libpve-network-api-perl\s*[:=\s]+v?(\d+)\.(\d+)\.(\d+)(?:[~+\-][0-9A-Za-z.]+)?",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[~+\-][0-9A-Za-z.]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def evaluate_libpve_network_version(major: int, minor: int, patch: int) -> Tuple[bool, str, str]:
    """
    Evaluate a `libpve-network-api-perl` version tuple against CVE-2026-158251.
    Affected: < 1.6.16.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor}.{patch}"
    if ver < FIXED_TUPLE:
        return (
            True,
            FIXED_VERSION,
            (
                f"Proxmox VE {PACKAGE_NAME} {disp} (< {FIXED_VERSION}) is vulnerable to "
                f"{TARGET_CVE} (CVSS v4.0: {CVSS_SCORE}, SDN subnet OS command injection); "
                f"fixed in {FIXED_VERSION}."
            ),
        )
    return (
        False,
        FIXED_VERSION,
        f"Proxmox VE {PACKAGE_NAME} {disp} is patched (>= {FIXED_VERSION}) against {TARGET_CVE}.",
    )


class ProxmoxVeSdnAuditPlugin(BasePlugin):
    name = "proxmox_ve_cve_2026_158251_audit"
    description = (
        "Passive version compliance check for Proxmox VE libpve-network-api-perl "
        "SDN OS command injection vulnerability (CVE-2026-158251, CVSS 9.4)"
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
                if any(tok in str(v).lower() for tok in ("proxmox", "pve", "https")):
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

        sdn_subnets = os.path.join(base_dir, "sdn", "subnets.cfg")
        if os.path.isfile(sdn_subnets):
            indicators["sdn_subnets_cfg"] = "present"

        candidate_files = (
            "status",
            os.path.join("var", "lib", "dpkg", "status"),
            "dpkg_status.txt",
            "pveversion.txt",
            "packages.txt",
            "inventory.json",
            "inventory.yml",
            "version",
        )
        for fname in candidate_files:
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            if fname not in ("version",) and PACKAGE_NAME not in content.lower():
                continue

            parsed = parse_libpve_network_version(content)
            if parsed:
                parsed_ver = parsed
                evidence.append(
                    f"{PACKAGE_NAME} version extracted from {fname}: {parsed[0]}.{parsed[1]}.{parsed[2]}"
                )
                break

        return parsed_ver, indicators, evidence

    def _build_base_urls(
        self, target: str, port: Optional[int], use_https: Optional[bool]
    ) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "http" if use_https is False else "https"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}:8006"]
        return [f"https://{host}:8006", f"https://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Tuple[int, int, int]], bool, bool, Optional[str], List[str]]:
        evidence: List[str] = []
        service_responsive = False
        pve_detected = False
        pve_release: Optional[str] = None

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/api2/json/version", "/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/html,*/*",
                    },
                )
                headers: Dict[str, str] = {}
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                if "pve-api-daemon" in server_hdr.lower() or "proxmox" in body.lower():
                    pve_detected = True

                if path == "/api2/json/version" and body:
                    try:
                        payload = json.loads(body)
                        data = payload.get("data") if isinstance(payload, dict) else None
                        if isinstance(data, dict) and data.get("version"):
                            pve_detected = True
                            pve_release = str(data.get("version"))
                            evidence.append(
                                f"Proxmox VE pve-manager version {pve_release} observed at {url}"
                            )
                    except Exception:
                        pass

                parsed = parse_libpve_network_version(body)
                if parsed:
                    evidence.append(f"Extracted {PACKAGE_NAME} version from passive GET {url}")
                    return parsed, True, True, pve_release, evidence

        return None, service_responsive, pve_detected, pve_release, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = (
            self.options.get("libpve_version")
            or self.options.get("package_version")
            or self.options.get("version")
        )
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        pve_detected = False
        pve_release: Optional[str] = None
        parsed: Optional[Tuple[int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_libpve_network_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, pve_detected, pve_release, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            if pve_detected:
                rel_note = f" (pve-manager {pve_release})" if pve_release else ""
                finding = (
                    f"Proxmox VE{rel_note} detected, but `{PACKAGE_NAME}` package version "
                    "is not exposed over unauthenticated HTTP. Inspect `/var/lib/dpkg/status` "
                    "via `--project-dir` or supply `--version` (`dpkg-query -W libpve-network-api-perl`)."
                )
            elif service_responsive:
                finding = f"Endpoint responsive, but no Proxmox VE `{PACKAGE_NAME}` version metadata observed."
            else:
                finding = f"Could not passively determine Proxmox VE `{PACKAGE_NAME}` version."

            res: Dict = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if pve_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    f"Verify `{PACKAGE_NAME}` package version on Proxmox VE nodes and upgrade "
                    f"to {FIXED_VERSION} or later. Restrict the `PVESDNAdmin` role to trusted administrators."
                ),
                "evidence": evidence,
            }
            if pve_release:
                res["detected_pve_version"] = pve_release
            return res

        vuln, fixed, reason = evaluate_libpve_network_version(*parsed)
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
                    f"Upgrade `{PACKAGE_NAME}` immediately to version {fixed} or later across all "
                    "Proxmox VE cluster nodes (`apt update && apt dist-upgrade`), and audit `PVESDNAdmin` assignments."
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
        description="Proxmox VE SDN libpve-network-api-perl Compliance Audit (CVE-2026-158251)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target Proxmox VE URL, hostname/IP, or local dpkg/inventory directory",
    )
    parser.add_argument(
        "--version",
        dest="libpve_version",
        help="Override detected libpve-network-api-perl version (e.g. 1.6.15)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTPS port (default probes 8006/443)")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing dpkg status or pveversion inventory",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.libpve_version:
        opts["libpve_version"] = args.libpve_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ProxmoxVeSdnAuditPlugin(args.target, opts).run_audit())
