#!/usr/bin/env python3
"""
RTMS Audit Plugin — Eclipse Mojarra Facelets c:set Double EL Evaluation Compliance Audit
Target CVE:
  - CVE-2026-147453 (CVSS v4.0: 9.2, Critical): Double Expression Language (EL) evaluation
    in Eclipse Mojarra (`org.glassfish:jakarta.faces` / `org.glassfish.mojarra:mojarra`)
    Facelets `c:set` tag when its body references client-influenced data.

Affected Versions:
  - Eclipse Mojarra 2.3.3.102 through 4.0.31 (2.3.x, 3.0.x, 4.0.0–<4.0.32; fixed in 4.0.32+)
  - Eclipse Mojarra 4.1.0 through 4.1.22 (< 4.1.23; fixed in 4.1.23+)
  - Eclipse Mojarra 5.0.0-M1 through 5.0.0-M14 (< 5.0.0-M15; fixed in 5.0.0-M15+)

Strictly read-only passive compliance check via supplied version string, read-only local
Java/Maven/Gradle manifest and JAR filename inspection (`pom.xml`, `build.gradle`,
`build.gradle.kts`, `gradle.lockfile`, `pom.properties`, `MANIFEST.MF`,
`jakarta.faces-*.jar`, `javax.faces-*.jar`, `mojarra-*.jar`), or passive HTTP GET header
and metadata inspection.
Does NOT invoke Facelets tags, inject expressions, or modify any files.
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


MOJARRA_CVES: List[str] = ["CVE-2026-147453"]

# (major, minor, patch, micro, prerelease_tokens)
MojarraVer = Tuple[int, int, int, int, Tuple[Union[int, str], ...]]

MOJARRA_VER_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?(?:[-.]([A-Za-z][0-9A-Za-z.-]*))?"
)

MOJARRA_JAR_RE = re.compile(
    r"(?:jakarta\.faces|javax\.faces|jsf-impl|mojarra(?:-[a-z0-9]+)*)-"
    r"(\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)\.jar$",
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


def parse_mojarra_raw_version(text: str) -> Optional[MojarraVer]:
    """
    Parse a standalone Mojarra version string into (major, minor, patch, micro, prerelease).
    Examples:
      - '2.3.3.102' -> (2, 3, 3, 102, ())
      - '4.0.31'    -> (4, 0, 31, 0, ())
      - '5.0.0-M14' -> (5, 0, 0, 0, ('m', 14))
    """
    if not text:
        return None
    m = MOJARRA_VER_RE.search(text.strip())
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3))
    micro = int(m.group(4)) if m.group(4) is not None else 0
    pre_raw = m.group(5)
    if pre_raw and pre_raw.lower() in ("jar", "final", "release", "ga"):
        pre_raw = None
    return (major, minor, patch, micro, _split_prerelease(pre_raw))


def format_mojarra_version(ver: MojarraVer) -> str:
    base = (
        f"{ver[0]}.{ver[1]}.{ver[2]}.{ver[3]}"
        if ver[3] > 0
        else f"{ver[0]}.{ver[1]}.{ver[2]}"
    )
    pre = ver[4]
    if not pre:
        return base
    if len(pre) == 2 and pre[0] == "m" and isinstance(pre[1], int):
        return f"{base}-M{pre[1]}"
    return f"{base}-{'.'.join(str(p) for p in pre)}"


def compare_mojarra_version(a: MojarraVer, b: MojarraVer) -> int:
    """Compare two MojarraVer tuples; prereleases sort below their final release."""
    if a[:4] != b[:4]:
        return -1 if a[:4] < b[:4] else 1
    pre_a, pre_b = a[4], b[4]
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


def parse_eclipse_mojarra_version(text: str) -> Optional[MojarraVer]:
    """
    Extract an Eclipse Mojarra / Jakarta Faces version from Maven/Gradle manifests,
    JAR filenames, HTTP headers, or a standalone version string.
    """
    if not text:
        return None
    clean = text.strip()

    ver_pat = r"v?(\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)"
    contextual_patterns = [
        rf"<(?:mojarra|jakarta\.faces|javax\.faces|jsf)[.\-_]version>\s*{ver_pat}\s*</(?:mojarra|jakarta\.faces|javax\.faces|jsf)[.\-_]version>",
        rf"<groupId>\s*org\.glassfish(?:\.mojarra)?\s*</groupId>[\s\S]{{0,150}}?<artifactId>\s*(?:jakarta\.faces|javax\.faces|mojarra)\s*</artifactId>[\s\S]{{0,150}}?<version>\s*{ver_pat}\s*</version>",
        rf"org\.glassfish(?:\.mojarra)?:(?:jakarta\.faces|javax\.faces|mojarra):{ver_pat}",
        rf"(?:eclipse[_\-\s]*mojarra|mojarra|jakarta\.faces|javax\.faces)[\"'=:\s/\-]+{ver_pat}",
        rf"^\s*{ver_pat}\s*$",
    ]
    for pat in contextual_patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            parsed = parse_mojarra_raw_version(m.group(1))
            if parsed:
                return parsed
    return None


def is_eclipse_mojarra_version_vulnerable(version: MojarraVer) -> Tuple[bool, str, str]:
    """
    Evaluate a parsed Eclipse Mojarra version against CVE-2026-147453:
      - 2.3.3.102 <= v < 4.0.32       -> Vulnerable (fixed in 4.0.32)
      - 4.1.0 <= v < 4.1.23           -> Vulnerable (fixed in 4.1.23)
      - 5.0.0-M1 <= v < 5.0.0-M15     -> Vulnerable (fixed in 5.0.0-M15)
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = format_mojarra_version(version)

    min_affected: MojarraVer = (2, 3, 3, 102, ())
    fixed_40: MojarraVer = (4, 0, 32, 0, ())
    start_41: MojarraVer = (4, 1, 0, 0, ())
    fixed_41: MojarraVer = (4, 1, 23, 0, ())
    start_50_m1: MojarraVer = (5, 0, 0, 0, ("m", 1))
    fixed_50_m15: MojarraVer = (5, 0, 0, 0, ("m", 15))

    if (
        compare_mojarra_version(version, min_affected) >= 0
        and compare_mojarra_version(version, fixed_40) < 0
    ):
        return (
            True,
            "4.0.32",
            (
                f"Eclipse Mojarra {ver_str} is in affected range 2.3.3.102–4.0.31 "
                "for CVE-2026-147453 (Facelets c:set double EL evaluation)."
            ),
        )

    if (
        compare_mojarra_version(version, start_41) >= 0
        and compare_mojarra_version(version, fixed_41) < 0
    ):
        return (
            True,
            "4.1.23",
            (
                f"Eclipse Mojarra {ver_str} is in affected range 4.1.0–4.1.22 "
                "for CVE-2026-147453 (Facelets c:set double EL evaluation)."
            ),
        )

    if (
        compare_mojarra_version(version, start_50_m1) >= 0
        and compare_mojarra_version(version, fixed_50_m15) < 0
    ):
        return (
            True,
            "5.0.0-M15",
            (
                f"Eclipse Mojarra {ver_str} is in affected milestone range 5.0.0-M1–5.0.0-M14 "
                "for CVE-2026-147453 (Facelets c:set double EL evaluation)."
            ),
        )

    if compare_mojarra_version(version, start_41) < 0:
        fixed = "4.0.32"
    elif compare_mojarra_version(version, start_50_m1) < 0:
        fixed = "4.1.23"
    else:
        fixed = "5.0.0-M15"

    return (
        False,
        fixed,
        f"Eclipse Mojarra {ver_str} is not in an affected range for CVE-2026-147453.",
    )


class EclipseMojarraAuditPlugin(BasePlugin):
    name = "eclipse_mojarra_cve_2026_147453_audit"
    description = (
        "Passive version compliance check for Eclipse Mojarra Facelets c:set "
        "double EL evaluation vulnerability (CVE-2026-147453, CVSS 9.2)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "eclipse_mojarra_cve_2026_147453_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-147453",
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

    def _scan_project_dir(self, base_dir: str) -> Tuple[Optional[MojarraVer], List[str]]:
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
            os.path.join("META-INF", "maven", "org.glassfish", "jakarta.faces", "pom.properties"),
            os.path.join("META-INF", "maven", "org.glassfish", "javax.faces", "pom.properties"),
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
            low = content.lower()
            if rel_path.endswith("pom.properties") and (
                "jakarta.faces" in low or "javax.faces" in low or "mojarra" in low
            ):
                m_ver = re.search(r"^\s*version\s*=\s*(\S+)", content, re.MULTILINE)
                if m_ver:
                    parsed = parse_mojarra_raw_version(m_ver.group(1))
                    if parsed:
                        evidence.append(
                            f"Eclipse Mojarra {format_mojarra_version(parsed)} extracted from {rel_path}"
                        )
                        return parsed, evidence
            if not any(tok in low for tok in ("mojarra", "jakarta.faces", "javax.faces")):
                continue
            parsed = parse_eclipse_mojarra_version(content)
            if parsed:
                evidence.append(
                    f"Eclipse Mojarra {format_mojarra_version(parsed)} extracted from {rel_path}"
                )
                return parsed, evidence

        # 2. Read-only JAR filename scan in common Java EE / Jakarta EE deployment paths
        jar_dirs = (
            base_dir,
            os.path.join(base_dir, "lib"),
            os.path.join(base_dir, "WEB-INF", "lib"),
            os.path.join(base_dir, "BOOT-INF", "lib"),
            os.path.join(base_dir, "glassfish", "modules"),
            os.path.join(base_dir, "modules"),
            os.path.join(base_dir, "target", "lib"),
            os.path.join(base_dir, "build", "libs"),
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
                m = MOJARRA_JAR_RE.match(entry)
                if m:
                    parsed = parse_mojarra_raw_version(m.group(1))
                    if parsed:
                        rel_jar = os.path.relpath(os.path.join(jdir, entry), base_dir)
                        evidence.append(
                            f"Eclipse Mojarra {format_mojarra_version(parsed)} detected from JAR {rel_jar}"
                        )
                        return parsed, evidence

        return None, evidence

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[MojarraVer], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/actuator/info", "/", "/index.xhtml", "/faces/index.xhtml"):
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
                    moj_obj = data.get("mojarra")
                    raw_ver = data.get("mojarraVersion") or (
                        moj_obj.get("version") if isinstance(moj_obj, dict) else None
                    )
                    if raw_ver:
                        parsed = parse_mojarra_raw_version(str(raw_ver))
                        if parsed:
                            evidence.append(
                                f"Eclipse Mojarra {format_mojarra_version(parsed)} extracted from JSON at {path}"
                            )
                            return parsed, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            low = combined.lower()
            if any(tok in low for tok in ("mojarra", "jakarta.faces", "javax.faces", "jsf/")):
                parsed = parse_eclipse_mojarra_version(combined)
                if parsed:
                    evidence.append(
                        f"Eclipse Mojarra {format_mojarra_version(parsed)} extracted passively from {path}"
                    )
                    return parsed, evidence
                evidence.append(
                    f"JSF/Mojarra indicators observed on {path} (exact version not disclosed)"
                )

        return None, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("mojarra_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        detected: Optional[MojarraVer] = None

        if raw_version:
            evidence.append(f"Using supplied mojarra_version option: {raw_version}")
            detected = parse_eclipse_mojarra_version(str(raw_version))
            if not detected:
                return {
                    "plugin": self.name,
                    "target": self.target,
                    "status": "Inconclusive",
                    "cve": list(MOJARRA_CVES),
                    "severity": "INFO",
                    "finding": f"Unrecognized Eclipse Mojarra version format: '{raw_version}'.",
                    "remediation": (
                        "Upgrade Eclipse Mojarra (`org.glassfish:jakarta.faces`) to 4.0.32+, "
                        "4.1.23+, or 5.0.0-M15+."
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
                "cve": list(MOJARRA_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Eclipse Mojarra version "
                    "(provide --version or --project-dir containing pom.xml / build.gradle / jakarta.faces-*.jar)."
                ),
                "remediation": (
                    "Inspect `jakarta.faces-*.jar` / `javax.faces-*.jar` or Maven/Gradle dependencies "
                    "and upgrade Eclipse Mojarra to 4.0.32+, 4.1.23+, or 5.0.0-M15+."
                ),
                "evidence": evidence,
            }

        ver_str = format_mojarra_version(detected)
        vuln, fixed, reason = is_eclipse_mojarra_version_vulnerable(detected)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(MOJARRA_CVES),
                "severity": "CRITICAL",
                "cvss": 9.2,
                "detected_version": ver_str,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade Eclipse Mojarra to version {fixed} or later immediately "
                    "(patched releases: 4.0.32, 4.1.23, 5.0.0-M15)."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(MOJARRA_CVES),
            "severity": "NONE",
            "detected_version": ver_str,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Eclipse Mojarra CVE-2026-147453 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target URL, hostname, or local Java EE / Jakarta EE project or server directory",
    )
    parser.add_argument(
        "--version",
        dest="mojarra_version",
        help="Override detected Eclipse Mojarra version (e.g. 4.0.31 or 5.0.0-M14)",
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing pom.xml, build.gradle, or jakarta.faces-*.jar",
    )
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.mojarra_version:
        opts["mojarra_version"] = args.mojarra_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(EclipseMojarraAuditPlugin(args.target, opts).run_audit())
