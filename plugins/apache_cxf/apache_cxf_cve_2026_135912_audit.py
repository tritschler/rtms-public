#!/usr/bin/env python3
"""
RTMS Audit Plugin — Apache CXF JMS Transport StreamMessage Deserialization Compliance Audit
Target CVE:
  - CVE-2026-135912 (CVSS v3.1: 9.8, Critical): Unsafe Java deserialization in Apache CXF
    JMS transport when reading inbound StreamMessages (`StreamMessage.readObject()`) even
    when `allowObjectMessages` is disabled.

Affected Versions:
  - Apache CXF < 3.6.14 (Fixed in 3.6.14+)
  - Apache CXF 4.0.0 to < 4.1.10 (Fixed in 4.1.10+)
  - Apache CXF 4.2.0 to < 4.2.5 (Fixed in 4.2.5+)

Strictly read-only passive compliance check via supplied version string, read-only local
Java/Maven/Gradle manifest and JAR filename inspection (`pom.xml`, `build.gradle`,
`build.gradle.kts`, `gradle.lockfile`, `pom.properties`, `MANIFEST.MF`, `cxf-*.jar`),
or passive HTTP GET metadata inspection (`/actuator/info`, `/services`, `/cxf`, `/`).
Does NOT send SOAP/JMS messages, invoke endpoints with payloads, or modify files.
"""

import argparse
import json
import os
import re
import ssl
import urllib.request
from typing import Dict, List, Optional, Tuple, Union

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


APACHE_CXF_CVES: List[str] = ["CVE-2026-135912"]

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]

SEMVER_CORE_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:[-.]([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?"
)

CXF_JAR_RE = re.compile(
    r"(?:apache-)?cxf(?:-[a-z0-9]+)*-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\.jar$",
    re.IGNORECASE,
)


def _split_prerelease(pre_raw: Optional[str]) -> Tuple[Union[int, str], ...]:
    if not pre_raw:
        return ()
    tokens: List[Union[int, str]] = []
    for chunk in re.split(r"[.-]", pre_raw):
        if not chunk:
            continue
        m = re.match(r"^([A-Za-z]+)(\d+)$", chunk)
        if m:
            tokens.append(m.group(1).lower())
            tokens.append(int(m.group(2)))
        elif chunk.isdigit():
            tokens.append(int(chunk))
        else:
            tokens.append(chunk.lower())
    return tuple(tokens)


def parse_semver(text: str) -> Optional[SemVer]:
    """Parse a raw version string like '4.2.4' or '4.2.5-SNAPSHOT' into a SemVer tuple."""
    if not text:
        return None
    m = SEMVER_CORE_RE.search(text.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    # Ignore non-prerelease suffixes such as '.jar' or '.Final'
    if pre_raw and pre_raw.lower() in ("jar", "final", "release", "ga"):
        pre_raw = None
    return (major, minor, patch, _split_prerelease(pre_raw))


def format_semver(ver: SemVer) -> str:
    base = f"{ver[0]}.{ver[1]}.{ver[2]}"
    if not ver[3]:
        return base
    return f"{base}-{'.'.join(str(p) for p in ver[3])}"


def compare_semver(a: SemVer, b: SemVer) -> int:
    """Compare two SemVer tuples; prereleases sort below their final release."""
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
        if isinstance(part_a, int) and isinstance(part_b, int):
            return -1 if part_a < part_b else 1
        if isinstance(part_a, int) != isinstance(part_b, int):
            return -1 if isinstance(part_a, int) else 1
        return -1 if str(part_a) < str(part_b) else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


def parse_apache_cxf_version(text: str) -> Optional[SemVer]:
    """
    Extract an Apache CXF version from build manifests, JAR names, HTTP banners,
    or a standalone version string.
    """
    if not text:
        return None
    clean = text.strip()

    ver_pat = r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
    contextual_patterns = [
        rf"<cxf[.\-_]version>\s*{ver_pat}\s*</cxf[.\-_]version>",
        rf"<groupId>\s*org\.apache\.cxf\s*</groupId>[\s\S]{{0,250}}?<version>\s*{ver_pat}\s*</version>",
        rf"org\.apache\.cxf:[A-Za-z0-9._\-]+:{ver_pat}",
        rf"(?:apache[_\-\s]*cxf|cxf[_\-\s]*version|cxfVersion|cxf-core|cxf-rt-transports-jms)[\"'=:\s/\-]+{ver_pat}",
        rf"^\s*{ver_pat}\s*$",
    ]
    for pat in contextual_patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            parsed = parse_semver(m.group(1))
            if parsed:
                return parsed
    return None


def is_apache_cxf_version_vulnerable(version: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate an Apache CXF version against CVE-2026-135912:
      - < 3.6.14          -> Vulnerable (fixed in 3.6.14)
      - 4.0.0 .. < 4.1.10 -> Vulnerable (fixed in 4.1.10)
      - 4.2.0 .. < 4.2.5  -> Vulnerable (fixed in 4.2.5)
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = format_semver(version)

    if compare_semver(version, (3, 6, 14, ())) < 0:
        return (
            True,
            "3.6.14",
            f"Apache CXF {ver_str} is below 3.6.14 and is vulnerable to CVE-2026-135912.",
        )

    if compare_semver(version, (4, 0, 0, ())) >= 0 and compare_semver(version, (4, 1, 10, ())) < 0:
        return (
            True,
            "4.1.10",
            f"Apache CXF {ver_str} is in affected range 4.0.0–<4.1.10 for CVE-2026-135912.",
        )

    if compare_semver(version, (4, 2, 0, ())) >= 0 and compare_semver(version, (4, 2, 5, ())) < 0:
        return (
            True,
            "4.2.5",
            f"Apache CXF {ver_str} is in affected range 4.2.0–<4.2.5 for CVE-2026-135912.",
        )

    if compare_semver(version, (4, 0, 0, ())) < 0:
        fixed = "3.6.14"
    elif compare_semver(version, (4, 2, 0, ())) < 0:
        fixed = "4.1.10"
    else:
        fixed = "4.2.5"

    return (
        False,
        fixed,
        f"Apache CXF {ver_str} is compliant against CVE-2026-135912 ({fixed}+).",
    )


class ApacheCXFAuditPlugin(BasePlugin):
    name = "apache_cxf_cve_2026_135912_audit"
    description = (
        "Passive version compliance check for Apache CXF JMS transport StreamMessage "
        "deserialization vulnerability (CVE-2026-135912, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "apache_cxf_cve_2026_135912_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-135912",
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

    def _scan_project_dir(self, base_dir: str) -> Tuple[Optional[SemVer], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        # 1. Read-only Maven / Gradle / manifest files
        manifest_candidates = (
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "gradle.lockfile",
            os.path.join("META-INF", "MANIFEST.MF"),
            os.path.join("META-INF", "maven", "org.apache.cxf", "cxf-core", "pom.properties"),
            os.path.join(
                "META-INF", "maven", "org.apache.cxf", "cxf-rt-transports-jms", "pom.properties"
            ),
        )
        for rel_path in manifest_candidates:
            fpath = os.path.join(base_dir, rel_path)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(1048576)
            except Exception as e:
                evidence.append(f"Read-only manifest scan failed on {rel_path}: {e}")
                continue
            if rel_path.endswith("pom.properties") and "org.apache.cxf" in content.lower():
                m_ver = re.search(r"^\s*version\s*=\s*(\S+)", content, re.MULTILINE)
                if m_ver:
                    parsed = parse_semver(m_ver.group(1))
                    if parsed:
                        evidence.append(
                            f"Apache CXF {format_semver(parsed)} extracted from {rel_path}"
                        )
                        return parsed, evidence
            if "cxf" not in content.lower():
                continue
            parsed = parse_apache_cxf_version(content)
            if parsed:
                evidence.append(f"Apache CXF {format_semver(parsed)} extracted from {rel_path}")
                return parsed, evidence

        # 2. Read-only JAR filename scan in common deployment directories
        jar_dirs = (
            base_dir,
            os.path.join(base_dir, "lib"),
            os.path.join(base_dir, "WEB-INF", "lib"),
            os.path.join(base_dir, "BOOT-INF", "lib"),
            os.path.join(base_dir, "target", "lib"),
            os.path.join(base_dir, "build", "libs"),
            os.path.join(base_dir, "modules"),
        )
        for jdir in jar_dirs:
            if not os.path.isdir(jdir):
                continue
            try:
                entries = sorted(os.listdir(jdir))
            except Exception as e:
                evidence.append(f"Directory listing failed on {jdir}: {e}")
                continue
            for entry in entries:
                m = CXF_JAR_RE.match(entry)
                if m:
                    parsed = parse_semver(m.group(1))
                    if parsed:
                        rel_jar = os.path.relpath(os.path.join(jdir, entry), base_dir)
                        evidence.append(
                            f"Apache CXF {format_semver(parsed)} detected from JAR {rel_jar}"
                        )
                        return parsed, evidence

        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[SemVer], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/actuator/info", "/services", "/cxf", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/html, text/plain, */*",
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
                    cxf_obj = data.get("cxf")
                    raw_ver = data.get("cxfVersion") or (
                        cxf_obj.get("version") if isinstance(cxf_obj, dict) else None
                    )
                    if raw_ver:
                        parsed = parse_semver(str(raw_ver))
                        if parsed:
                            evidence.append(
                                f"Apache CXF {format_semver(parsed)} extracted from JSON at {path}"
                            )
                            return parsed, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            if "cxf" in combined.lower():
                parsed = parse_apache_cxf_version(combined)
                if parsed:
                    evidence.append(
                        f"Apache CXF {format_semver(parsed)} extracted passively from {path}"
                    )
                    return parsed, evidence
                evidence.append(
                    f"Apache CXF indicators observed on {path} (exact version not disclosed)"
                )

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("cxf_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        detected: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied cxf_version option: {raw_version}")
            detected = parse_apache_cxf_version(str(raw_version))
            if not detected:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(APACHE_CXF_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized Apache CXF version format: '{raw_version}'.",
                    "remediation": (
                        "Upgrade Apache CXF to version 3.6.14+, 4.1.10+, or 4.2.5+."
                    ),
                    "evidence": evidence,
                }
        elif project_dir:
            detected, scan_ev = self._scan_project_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            detected, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not detected:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APACHE_CXF_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Apache CXF version "
                    "(provide --version or --project-dir containing pom.xml / build.gradle / cxf-*.jar)."
                ),
                "remediation": (
                    "Verify Apache CXF versions in application dependencies or lib directories "
                    "and upgrade to 3.6.14+, 4.1.10+, or 4.2.5+."
                ),
                "evidence": evidence,
            }

        ver_str = format_semver(detected)
        vuln, fixed, reason = is_apache_cxf_version_vulnerable(detected)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(APACHE_CXF_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_str,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Apache CXF to version {fixed} or later immediately "
                    "(patched releases: 3.6.14, 4.1.10, 4.2.5) and audit JMS StreamMessage provider settings."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(APACHE_CXF_CVES),
            "severity": "NONE",
            "detected_version": ver_str,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Apache CXF CVE-2026-135912 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target", required=True, help="Target URL, hostname, or local Java project/lib directory"
    )
    parser.add_argument(
        "--version", dest="cxf_version", help="Override detected Apache CXF version (e.g. 4.2.4)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing pom.xml, build.gradle, or cxf-*.jar",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.cxf_version:
        opts["cxf_version"] = args.cxf_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ApacheCXFAuditPlugin(args.target, opts).run_audit())
