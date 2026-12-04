#!/usr/bin/env python3
"""
RTMS Audit Plugin — Apache Camel Netty HTTP Component Authentication Compliance Audit
Target CVE:
  - CVE-2026-115689 (CVSS v3.1: 9.1, Critical): Improper authentication in Apache Camel
    `camel-netty-http` due to shared `NettyHttpSecurityConfiguration` mutation across routes.

Affected Versions:
  - Apache Camel 4.0.0 to < 4.18.6 (Fixed in 4.18.6+ LTS)
  - Apache Camel 4.19.0 to < 4.22.3 (Fixed in 4.22.3+ LTS)
  - Apache Camel 4.23.0 to < 4.24.0 (Fixed in 4.24.0+)

Strictly read-only passive version compliance check via public HTTP/Actuator metadata,
read-only local build manifests (pom.xml / build.gradle), or supplied Apache Camel version.
"""

import argparse
import json
import os
import re
import ssl
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


APACHE_CAMEL_CVES: List[str] = ["CVE-2026-115689"]


def parse_apache_camel_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Apache Camel version string into (major, minor, patch).
    Examples:
      - '4.18.5' -> (4, 18, 5)
      - 'Apache Camel 4.22.2' -> (4, 22, 2)
      - '<camel.version>4.23.1</camel.version>' -> (4, 23, 1)
      - '{"camelVersion": "4.24.0"}' -> (4, 24, 0)
    """
    if not text:
        return None

    patterns = [
        r"<camel[.\-_]version>\s*v?(\d+)\.(\d+)\.(\d+)[^<]*</camel[.\-_]version>",
        r"(?:apache[_\-\s]*camel|camel[_\-\s]*version|camelVersion|camel-netty-http)[\"'=:\s/]+v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[.\-][A-Za-z0-9._\-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_apache_camel_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-115689:
      - 4.0.0 <= v < 4.18.6: Vulnerable (fixed in 4.18.6 LTS)
      - 4.19.0 <= v < 4.22.3: Vulnerable (fixed in 4.22.3 LTS)
      - 4.23.0 <= v < 4.24.0: Vulnerable (fixed in 4.24.0)
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if (4, 0, 0) <= version < (4, 18, 6):
        return (
            True,
            "4.18.6",
            f"Apache Camel {ver_str} is in affected range 4.0.0–<4.18.6 for CVE-2026-115689.",
        )

    if (4, 19, 0) <= version < (4, 22, 3):
        return (
            True,
            "4.22.3",
            f"Apache Camel {ver_str} is in affected range 4.19.0–<4.22.3 for CVE-2026-115689.",
        )

    if (4, 23, 0) <= version < (4, 24, 0):
        return (
            True,
            "4.24.0",
            f"Apache Camel {ver_str} is in affected range 4.23.0–<4.24.0 for CVE-2026-115689.",
        )

    if (4, 18, 6) <= version < (4, 19, 0):
        fixed = "4.18.6"
    elif (4, 22, 3) <= version < (4, 23, 0):
        fixed = "4.22.3"
    else:
        fixed = "4.24.0"

    return (
        False,
        fixed,
        f"Apache Camel {ver_str} is compliant against CVE-2026-115689.",
    )


class ApacheCamelAuditPlugin(BasePlugin):
    name = "apache_camel_cve_2026_115689_audit"
    description = (
        "Passive version compliance check for Apache Camel camel-netty-http shared "
        "NettyHttpSecurityConfiguration authentication flaw (CVE-2026-115689, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "apache_camel_cve_2026_115689_audit",
            "description": (
                "Passive version compliance check for Apache Camel camel-netty-http shared "
                "NettyHttpSecurityConfiguration authentication flaw (CVE-2026-115689, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-115689",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 8080))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _scan_manifest_dir(self, base_dir: str) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        for fname in ("pom.xml", "build.gradle", "build.gradle.kts"):
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(524288)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {fname}: {e}")
                continue
            parsed = parse_apache_camel_version(content)
            if parsed:
                ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                evidence.append(f"Apache Camel version extracted from {fname}: {ver_str}")
                return ver_str, evidence
        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/actuator/info", "/actuator/camelroutes", "/q/health", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/plain, */*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    camel_obj = data.get("camel")
                    raw_ver = data.get("camelVersion") or (
                        camel_obj.get("version") if isinstance(camel_obj, dict) else None
                    )
                    if raw_ver:
                        parsed = parse_apache_camel_version(str(raw_ver))
                        if parsed:
                            ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                            evidence.append(f"Apache Camel version extracted from JSON at {path}: {ver_str}")
                            return ver_str, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            if "camel" in combined.lower():
                parsed = parse_apache_camel_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"Apache Camel version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence
                evidence.append(f"Apache Camel indicators observed on {path} (exact version not disclosed)")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("camel_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied camel_version option: {raw_version}")
        elif project_dir:
            raw_version, scan_ev = self._scan_manifest_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APACHE_CAMEL_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine Apache Camel version.",
                "remediation": (
                    "Check Apache Camel dependency versions in pom.xml / build.gradle and upgrade "
                    "to 4.18.6+ (LTS), 4.22.3+ (LTS), or 4.24.0+."
                ),
                "evidence": evidence,
            }

        parsed = parse_apache_camel_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APACHE_CAMEL_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Apache Camel version format: '{raw_version}'.",
                "remediation": "Upgrade Apache Camel to 4.18.6+, 4.22.3+, or 4.24.0+.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_apache_camel_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(APACHE_CAMEL_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade Apache Camel to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(APACHE_CAMEL_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Apache Camel CVE-2026-115689 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL, hostname, or local project directory")
    parser.add_argument("--version", dest="camel_version", help="Override detected Apache Camel version string")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with pom.xml / build.gradle")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.camel_version:
        opts["camel_version"] = args.camel_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ApacheCamelAuditPlugin(args.target, opts).run_audit())
