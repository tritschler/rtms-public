#!/usr/bin/env python3
"""
RTMS Audit Plugin — Mbed TLS X.509 BasicConstraints Compliance Audit
Target CVE:
  - CVE-2026-10728 (CVSS v4.0: 9.1, Critical): Incorrect interpretation of the
    BasicConstraints extension in certain X.509 certificates when the CA Boolean
    field is omitted and pathLenConstraint is included, potentially treating a
    non-CA certificate as a Certificate Authority.

Affected Versions:
  - Mbed TLS <= 3.6.6 (patched in 3.6.7+)
  - Mbed TLS 4.0.0 through 4.1.0 (patched in 4.1.1+)

Strictly read-only passive compliance check via supplied version string,
read-only local source/header/build manifest inspection (build_info.h,
version.h, CMakeLists.txt, mbedtls.pc, vcpkg.json, conanfile.txt), or
passive HTTP/HTTPS banner inspection. Does NOT perform exploitation or
send malformed certificates.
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


MBED_TLS_CVES: List[str] = ["CVE-2026-10728"]


def parse_mbed_tls_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Mbed TLS version string into (major, minor, patch).
    Examples:
      - '3.6.6' -> (3, 6, 6)
      - 'Mbed TLS 4.1.0' -> (4, 1, 0)
      - '#define MBEDTLS_VERSION_STRING "3.6.5"' -> (3, 6, 5)
      - 'mbedtls/3.6.4' -> (3, 6, 4)
      - 'Version: 4.0.0' -> (4, 0, 0)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r'MBEDTLS_VERSION_STRING\s+"v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?"',
        r'project\(\s*["\']?Mbed\s*TLS["\']?\s+[^)]*?VERSION\s+v?(\d+)\.(\d+)\.(\d+)',
        r"mbed[\s_-]*tls[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r'["\'](?:mbed_?tls_?version|mbedtls)["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)',
        r"(?:^|\n)\s*Version\s*:\s*v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_mbed_tls_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Evaluate an Mbed TLS version tuple against CVE-2026-10728.
    Affected ranges:
      - <= 3.6.6 (fixed in 3.6.7)
      - 4.0.0 through 4.1.0 (fixed in 4.1.1)
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if version <= (3, 6, 6):
        fixed = "3.6.7"
        return (
            True,
            fixed,
            f"Mbed TLS {ver_str} (<= 3.6.6) is vulnerable to CVE-2026-10728 "
            f"(X.509 BasicConstraints CA interpretation flaw; CVSS v4.0 9.1, fixed in {fixed}).",
        )

    if (4, 0, 0) <= version <= (4, 1, 0):
        fixed = "4.1.1"
        return (
            True,
            fixed,
            f"Mbed TLS {ver_str} (4.0.0–4.1.0) is vulnerable to CVE-2026-10728 "
            f"(X.509 BasicConstraints CA interpretation flaw; CVSS v4.0 9.1, fixed in {fixed}).",
        )

    if version[0] <= 3:
        fixed = "3.6.7"
    else:
        fixed = "4.1.1"

    return (
        False,
        fixed,
        f"Mbed TLS {ver_str} is patched / outside the affected ranges for CVE-2026-10728.",
    )


class MbedTLSAuditPlugin(BasePlugin):
    name = "mbed_tls_cve_2026_10728_audit"
    description = (
        "Passive version compliance check for Mbed TLS X.509 BasicConstraints "
        "certificate validation flaw (CVE-2026-10728, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "mbed_tls_cve_2026_10728_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-10728",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _scan_project_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_relpaths = (
            os.path.join("include", "mbedtls", "build_info.h"),
            os.path.join("include", "mbedtls", "version.h"),
            "build_info.h",
            "version.h",
            "CMakeLists.txt",
            "mbedtls.pc",
            "vcpkg.json",
            "conanfile.txt",
        )
        for rel in candidate_relpaths:
            fpath = os.path.join(base_dir, rel)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(524288)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {rel}: {e}")
                continue
            if "mbed" not in content.lower():
                continue
            parsed = parse_mbed_tls_version(content)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Detected Mbed TLS {ver_str} in {rel}")
                return ver_str, evidence
        return None, evidence

    def _probe_http_banner(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = f"{base_url}/"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "*/*"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                hdr_lines = [f"{k}: {v}" for k, v in resp.headers.items()]
                body = resp.read(32768).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            hdr_lines = [f"{k}: {v}" for k, v in e.headers.items()] if e.headers else []
            try:
                body = e.read(16384).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
        except Exception as e:
            evidence.append(f"Passive HTTP probe {url} failed: {e}")
            return None, evidence

        combined = "\n".join(hdr_lines) + "\n" + body
        if "mbed" in combined.lower():
            parsed = parse_mbed_tls_version(combined)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Mbed TLS version extracted from HTTP metadata on {url}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("mbed_tls_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied mbed_tls_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_project_dir(str(project_dir))
            evidence.extend(scan_ev)
        elif self.target:
            raw_version, probe_ev = self._probe_http_banner(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MBED_TLS_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Mbed TLS version (provide --version from "
                    "package/firmware inventory or --project-dir containing Mbed TLS headers/manifests)."
                ),
                "remediation": (
                    "Upgrade Mbed TLS 3.6 LTS deployments to 3.6.7+ and 4.x deployments to 4.1.1+."
                ),
                "evidence": evidence,
            }

        parsed = parse_mbed_tls_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(MBED_TLS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Mbed TLS version format: '{raw_version}'.",
                "remediation": (
                    "Upgrade Mbed TLS 3.6 LTS deployments to 3.6.7+ and 4.x deployments to 4.1.1+."
                ),
                "evidence": evidence,
            }

        vuln, fixed, reason = is_mbed_tls_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(MBED_TLS_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade Mbed TLS to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MBED_TLS_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mbed TLS CVE-2026-10728 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target hostname/URL or local source directory")
    parser.add_argument("--version", dest="mbed_tls_version", help="Override detected Mbed TLS version (e.g. 3.6.6)")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with Mbed TLS headers or manifests")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.mbed_tls_version:
        opts["mbed_tls_version"] = args.mbed_tls_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(MbedTLSAuditPlugin(args.target, opts).run_audit())
