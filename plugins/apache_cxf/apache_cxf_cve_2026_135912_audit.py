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

Strictly read-only passive compliance check supporting:
  - Supplied version string (`--version`)
  - Local Java/Maven/Gradle project & deployment directories (`pom.xml`, `build.gradle`,
    `build.gradle.kts`, `gradle.lockfile`, `pom.properties`, `MANIFEST.MF`, `cxf-*.jar`)
  - Local Java archives in read-only mode (`.jar`, `.war`, `.ear`, including Spring Boot
    fat-JAR `BOOT-INF/lib/`, WAR `WEB-INF/lib/`, and shaded `META-INF/maven/org.apache.cxf/`)
  - CycloneDX / SPDX JSON SBOM files (`--sbom` or auto-discovered in `--project-dir`)
  - Explicit detection of the affected JMS transport artifact (`cxf-rt-transports-jms`)
  - Passive HTTP GET metadata inspection (`/actuator/info`, `/services`, `/cxf`, `/`)

Does NOT send SOAP/JMS messages, extract archives to disk, or modify any files.
"""

import argparse
import json
import os
import re
import ssl
import urllib.request
import zipfile
from typing import Dict, List, Optional, Tuple, Union

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


APACHE_CXF_CVES: List[str] = ["CVE-2026-135912"]
JMS_ARTIFACT_NAME = "cxf-rt-transports-jms"

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]

SEMVER_CORE_RE = re.compile(
    r"v?(\d+)\.(\d+)\.(\d+)(?:[-.]([0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*))?"
)

CXF_JAR_RE = re.compile(
    r"(?:^|/)((?:apache-)?cxf(?:-[a-z0-9]+)*)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\.jar$",
    re.IGNORECASE,
)

CXF_POM_PROPS_RE = re.compile(
    r"(?:^|/)META-INF/maven/org\.apache\.cxf/([^/]+)/pom\.properties$",
    re.IGNORECASE,
)

ARCHIVE_EXTENSIONS = (".jar", ".war", ".ear")
SBOM_CANDIDATE_FILES = (
    "sbom.json",
    "bom.json",
    "cyclonedx.json",
    "sbom.cdx.json",
    "sbom.spdx.json",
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


def extract_cxf_from_sbom_data(data: object) -> Tuple[Optional[SemVer], Optional[bool], List[str]]:
    """
    Passively extract Apache CXF version and `cxf-rt-transports-jms` presence
    from parsed CycloneDX or SPDX JSON SBOM structures.
    Returns (version, jms_transport_detected, evidence).
    """
    evidence: List[str] = []
    if not isinstance(data, dict):
        return None, None, evidence

    found_artifacts: List[Tuple[str, SemVer]] = []

    # 1. CycloneDX format: {"bomFormat": "CycloneDX", "components": [...]}
    components = data.get("components")
    if isinstance(components, list):
        for comp in components:
            if not isinstance(comp, dict):
                continue
            group = str(comp.get("group", "")).strip().lower()
            name = str(comp.get("name", "")).strip()
            purl = str(comp.get("purl", "")).strip()
            ver_raw = str(comp.get("version", "")).strip()

            is_cxf = (
                group == "org.apache.cxf"
                or "pkg:maven/org.apache.cxf/" in purl.lower()
                or name.lower().startswith("cxf-")
                or name.lower() == "apache-cxf"
            )
            if not is_cxf:
                continue

            if not ver_raw and "@" in purl:
                ver_raw = purl.split("@", 1)[1].split("?", 1)[0]
            parsed = parse_semver(ver_raw)
            if parsed:
                artifact_name = name or (
                    purl.split("pkg:maven/org.apache.cxf/", 1)[-1].split("@", 1)[0]
                    if "pkg:maven/org.apache.cxf/" in purl.lower()
                    else "apache-cxf"
                )
                found_artifacts.append((artifact_name.lower(), parsed))

    # 2. SPDX format: {"spdxVersion": "SPDX-...", "packages": [...]}
    packages = data.get("packages")
    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name", "")).strip()
            ver_raw = str(pkg.get("versionInfo", "")).strip()
            purls: List[str] = []
            ext_refs = pkg.get("externalRefs")
            if isinstance(ext_refs, list):
                for ref in ext_refs:
                    if isinstance(ref, dict) and str(ref.get("referenceType", "")).lower() == "purl":
                        purls.append(str(ref.get("referenceLocator", "")))

            cxf_purl = next((p for p in purls if "pkg:maven/org.apache.cxf/" in p.lower()), "")
            is_cxf = (
                bool(cxf_purl)
                or "org.apache.cxf" in name.lower()
                or name.lower().startswith("cxf-")
            )
            if not is_cxf:
                continue

            if not ver_raw and "@" in cxf_purl:
                ver_raw = cxf_purl.split("@", 1)[1].split("?", 1)[0]
            parsed = parse_semver(ver_raw)
            if parsed:
                artifact_name = (
                    cxf_purl.split("org.apache.cxf/", 1)[-1].split("@", 1)[0]
                    if "org.apache.cxf/" in cxf_purl.lower()
                    else name.split(":")[-1]
                )
                found_artifacts.append((artifact_name.lower(), parsed))

    if not found_artifacts:
        return None, None, evidence

    jms_entries = [ver for art, ver in found_artifacts if JMS_ARTIFACT_NAME in art]
    if jms_entries:
        chosen = jms_entries[0]
        evidence.append(
            f"SBOM lists {JMS_ARTIFACT_NAME} {format_semver(chosen)} (JMS transport present)"
        )
        return chosen, True, evidence

    chosen_art, chosen_ver = found_artifacts[0]
    evidence.append(
        f"SBOM lists Apache CXF artifact '{chosen_art}' {format_semver(chosen_ver)} "
        f"({JMS_ARTIFACT_NAME} not listed in SBOM)"
    )
    return chosen_ver, False, evidence


def scan_java_archive_readonly(archive_path: str) -> Tuple[Optional[SemVer], Optional[bool], List[str]]:
    """
    Strictly read-only inspection of a local `.jar`, `.war`, or `.ear` archive
    using zipfile metadata (no extraction to disk).
    Detects Apache CXF version and whether `cxf-rt-transports-jms` is bundled.
    """
    evidence: List[str] = []
    if not archive_path or not os.path.isfile(archive_path):
        return None, None, evidence

    found_artifacts: List[Tuple[str, SemVer, str]] = []
    archive_name = os.path.basename(archive_path)

    # Check outer archive filename itself (e.g., cxf-rt-transports-jms-4.2.4.jar)
    m_outer = CXF_JAR_RE.search(archive_name)
    if m_outer:
        parsed_outer = parse_semver(m_outer.group(2))
        if parsed_outer:
            found_artifacts.append((m_outer.group(1).lower(), parsed_outer, archive_name))

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            names = zf.namelist()
            for entry in names:
                # Nested JARs inside WAR (WEB-INF/lib/) or Spring Boot fat-JAR (BOOT-INF/lib/)
                m_jar = CXF_JAR_RE.search(entry)
                if m_jar:
                    parsed = parse_semver(m_jar.group(2))
                    if parsed:
                        found_artifacts.append(
                            (m_jar.group(1).lower(), parsed, f"{archive_name}!/{entry}")
                        )
                    continue

                # Maven pom.properties inside shaded/repackaged JARs
                m_pom = CXF_POM_PROPS_RE.search(entry)
                if m_pom:
                    art_id = m_pom.group(1).lower()
                    try:
                        raw_bytes = zf.read(entry)[:65536]
                        content = raw_bytes.decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    m_ver = re.search(r"^\s*version\s*=\s*(\S+)", content, re.MULTILINE)
                    if m_ver:
                        parsed = parse_semver(m_ver.group(1))
                        if parsed:
                            found_artifacts.append((art_id, parsed, f"{archive_name}!/{entry}"))

            # Fallback: inspect META-INF/MANIFEST.MF inside direct CXF JAR
            if not found_artifacts and "META-INF/MANIFEST.MF" in names:
                try:
                    mf_text = zf.read("META-INF/MANIFEST.MF")[:65536].decode(
                        "utf-8", errors="ignore"
                    )
                except Exception:
                    mf_text = ""
                if "org.apache.cxf" in mf_text.lower() or "apache cxf" in mf_text.lower():
                    m_ver = re.search(
                        r"^(?:Implementation-Version|Bundle-Version)\s*:\s*(\S+)",
                        mf_text,
                        re.MULTILINE | re.IGNORECASE,
                    )
                    if m_ver:
                        parsed = parse_semver(m_ver.group(1))
                        if parsed:
                            art_name = (
                                JMS_ARTIFACT_NAME
                                if JMS_ARTIFACT_NAME in mf_text.lower()
                                else "apache-cxf"
                            )
                            found_artifacts.append(
                                (art_name, parsed, f"{archive_name}!/META-INF/MANIFEST.MF")
                            )
    except Exception as e:
        evidence.append(f"Read-only archive scan failed on {archive_name}: {e}")
        return None, None, evidence

    if not found_artifacts:
        return None, None, evidence

    jms_entries = [(art, ver, src) for art, ver, src in found_artifacts if JMS_ARTIFACT_NAME in art]
    if jms_entries:
        _, chosen_ver, src = jms_entries[0]
        evidence.append(
            f"Detected {JMS_ARTIFACT_NAME} {format_semver(chosen_ver)} in {src} (JMS transport present)"
        )
        return chosen_ver, True, evidence

    chosen_art, chosen_ver, src = found_artifacts[0]
    evidence.append(
        f"Detected Apache CXF artifact '{chosen_art}' {format_semver(chosen_ver)} in {src} "
        f"({JMS_ARTIFACT_NAME} not found in archive)"
    )
    return chosen_ver, False, evidence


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
    version = "1.1.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "apache_cxf_cve_2026_135912_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-135912",
            "version": "1.1.0",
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

    def _scan_sbom_file(self, sbom_path: str) -> Tuple[Optional[SemVer], Optional[bool], List[str]]:
        evidence: List[str] = []
        if not sbom_path or not os.path.isfile(sbom_path):
            return None, None, evidence
        try:
            with open(sbom_path, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.read(10485760)
            data = json.loads(raw)
        except Exception as e:
            evidence.append(f"Read-only SBOM parse failed on {os.path.basename(sbom_path)}: {e}")
            return None, None, evidence
        ver, has_jms, sbom_ev = extract_cxf_from_sbom_data(data)
        evidence.extend(sbom_ev)
        return ver, has_jms, evidence

    def _scan_project_dir(
        self, base_dir: str
    ) -> Tuple[Optional[SemVer], Optional[bool], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, None, evidence

        # 1. Auto-discovered SBOM JSON files in project directory
        for sbom_name in SBOM_CANDIDATE_FILES:
            sbom_path = os.path.join(base_dir, sbom_name)
            if os.path.isfile(sbom_path):
                ver, has_jms, sbom_ev = self._scan_sbom_file(sbom_path)
                evidence.extend(sbom_ev)
                if ver:
                    return ver, has_jms, evidence

        # 2. Read-only Maven / Gradle / manifest files
        manifest_candidates = (
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "gradle.lockfile",
            os.path.join("META-INF", "MANIFEST.MF"),
            os.path.join(
                "META-INF", "maven", "org.apache.cxf", JMS_ARTIFACT_NAME, "pom.properties"
            ),
            os.path.join("META-INF", "maven", "org.apache.cxf", "cxf-core", "pom.properties"),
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
            has_jms: Optional[bool] = None
            if rel_path in ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"):
                has_jms = JMS_ARTIFACT_NAME in low
            elif JMS_ARTIFACT_NAME in rel_path.lower() or JMS_ARTIFACT_NAME in low:
                has_jms = True

            if rel_path.endswith("pom.properties") and "org.apache.cxf" in low:
                m_ver = re.search(r"^\s*version\s*=\s*(\S+)", content, re.MULTILINE)
                if m_ver:
                    parsed = parse_semver(m_ver.group(1))
                    if parsed:
                        jms_note = " (JMS transport present)" if has_jms else ""
                        evidence.append(
                            f"Apache CXF {format_semver(parsed)} extracted from {rel_path}{jms_note}"
                        )
                        return parsed, has_jms, evidence
            if "cxf" not in low:
                continue
            parsed = parse_apache_cxf_version(content)
            if parsed:
                jms_note = (
                    f" ({JMS_ARTIFACT_NAME} present)"
                    if has_jms is True
                    else (
                        f" ({JMS_ARTIFACT_NAME} not referenced in {rel_path})"
                        if has_jms is False
                        else ""
                    )
                )
                evidence.append(
                    f"Apache CXF {format_semver(parsed)} extracted from {rel_path}{jms_note}"
                )
                return parsed, has_jms, evidence

        # 3. Read-only JAR filename and archive (.jar/.war/.ear) scan in common directories
        jar_dirs = (
            base_dir,
            os.path.join(base_dir, "lib"),
            os.path.join(base_dir, "WEB-INF", "lib"),
            os.path.join(base_dir, "BOOT-INF", "lib"),
            os.path.join(base_dir, "target"),
            os.path.join(base_dir, "target", "lib"),
            os.path.join(base_dir, "build", "libs"),
            os.path.join(base_dir, "modules"),
        )
        matched_jars: List[Tuple[str, SemVer, str]] = []
        nested_archives: List[str] = []

        for jdir in jar_dirs:
            if not os.path.isdir(jdir):
                continue
            try:
                entries = sorted(os.listdir(jdir))
            except Exception as e:
                evidence.append(f"Directory listing failed on {jdir}: {e}")
                continue
            for entry in entries:
                full_entry = os.path.join(jdir, entry)
                if not os.path.isfile(full_entry):
                    continue
                m = CXF_JAR_RE.search(entry)
                if m:
                    parsed = parse_semver(m.group(2))
                    if parsed:
                        rel_jar = os.path.relpath(full_entry, base_dir)
                        matched_jars.append((m.group(1).lower(), parsed, rel_jar))
                elif entry.lower().endswith(ARCHIVE_EXTENSIONS):
                    nested_archives.append(full_entry)

        if matched_jars:
            jms_jars = [(a, v, r) for a, v, r in matched_jars if JMS_ARTIFACT_NAME in a]
            if jms_jars:
                _, chosen_ver, rel_jar = jms_jars[0]
                evidence.append(
                    f"Apache CXF {format_semver(chosen_ver)} detected from JAR {rel_jar} "
                    "(JMS transport present)"
                )
                return chosen_ver, True, evidence
            chosen_art, chosen_ver, rel_jar = matched_jars[0]
            evidence.append(
                f"Apache CXF {format_semver(chosen_ver)} detected from JAR {rel_jar} "
                f"({JMS_ARTIFACT_NAME} JAR not found in scanned directories)"
            )
            return chosen_ver, False, evidence

        # 4. Inspect packaged .war / .ear / fat-.jar archives in read-only mode
        for arch_path in nested_archives[:25]:
            ver, has_jms, arch_ev = scan_java_archive_readonly(arch_path)
            evidence.extend(arch_ev)
            if ver:
                return ver, has_jms, evidence

        return None, None, evidence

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
        sbom_path = self.options.get("sbom_path") or (
            self.target
            if os.path.isfile(self.target) and self.target.lower().endswith(".json")
            else ""
        )
        archive_path = self.options.get("archive_path") or (
            self.target
            if os.path.isfile(self.target) and self.target.lower().endswith(ARCHIVE_EXTENSIONS)
            else ""
        )
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        require_jms = bool(self.options.get("require_jms", False))

        evidence: List[str] = []
        detected: Optional[SemVer] = None
        jms_transport_detected: Optional[bool] = None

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
        elif sbom_path:
            detected, jms_transport_detected, sbom_ev = self._scan_sbom_file(str(sbom_path))
            evidence.extend(sbom_ev)
        elif archive_path:
            detected, jms_transport_detected, arch_ev = scan_java_archive_readonly(
                str(archive_path)
            )
            evidence.extend(arch_ev)
        elif project_dir:
            detected, jms_transport_detected, scan_ev = self._scan_project_dir(str(project_dir))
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
                    "(provide --version, --sbom, --archive (.jar/.war/.ear), or --project-dir)."
                ),
                "remediation": (
                    "Verify Apache CXF versions in application dependencies, SBOMs, or WAR/JAR "
                    "archives and upgrade to 3.6.14+, 4.1.10+, or 4.2.5+."
                ),
                "evidence": evidence,
            }

        ver_str = format_semver(detected)
        vuln, fixed, reason = is_apache_cxf_version_vulnerable(detected)

        if vuln and require_jms and jms_transport_detected is False:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "OK",
                "cve": list(APACHE_CXF_CVES),
                "severity": "NONE",
                "detected_version": ver_str,
                "fixed_version": fixed,
                "jms_transport_detected": False,
                "finding": (
                    f"Apache CXF {ver_str} is in an affected version range, but "
                    f"`{JMS_ARTIFACT_NAME}` was not detected in the inspected artifact/SBOM "
                    "(--require-jms enabled)."
                ),
                "remediation": (
                    f"Upgrading Apache CXF to {fixed}+ is still recommended as defense-in-depth."
                ),
                "evidence": evidence,
            }

        if vuln:
            jms_context = ""
            if jms_transport_detected is True:
                jms_context = f" Confirmed `{JMS_ARTIFACT_NAME}` presence in dependencies/archive."
            elif jms_transport_detected is False:
                jms_context = (
                    f" Note: `{JMS_ARTIFACT_NAME}` was not observed in the scanned artifact/SBOM "
                    "(CVE-2026-135912 specifically impacts the JMS transport; upgrade recommended for compliance)."
                )
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(APACHE_CXF_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_str,
                "fixed_version": fixed,
                "jms_transport_detected": jms_transport_detected,
                "finding": f"{reason}{jms_context}",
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
            "jms_transport_detected": jms_transport_detected,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Apache CXF CVE-2026-135912 Passive Compliance Audit"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target URL, hostname, local project directory, Java archive (.jar/.war/.ear), or SBOM (.json)",
    )
    parser.add_argument(
        "--version", dest="cxf_version", help="Override detected Apache CXF version (e.g. 4.2.4)"
    )
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local directory containing pom.xml, build.gradle, SBOM, or JAR/WAR/EAR files",
    )
    parser.add_argument(
        "--archive",
        dest="archive_path",
        help="Optional local .jar, .war, or .ear archive to inspect in read-only mode",
    )
    parser.add_argument(
        "--sbom",
        dest="sbom_path",
        help="Optional local CycloneDX or SPDX JSON SBOM file to inspect in read-only mode",
    )
    parser.add_argument(
        "--require-jms",
        action="store_true",
        help="Only flag Vulnerable when cxf-rt-transports-jms is detected (when artifact/SBOM is scanned)",
    )
    args = parser.parse_args()
    opts: Dict[str, Union[str, bool]] = {}
    if args.cxf_version:
        opts["cxf_version"] = args.cxf_version
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    if args.archive_path:
        opts["archive_path"] = args.archive_path
    if args.sbom_path:
        opts["sbom_path"] = args.sbom_path
    if args.require_jms:
        opts["require_jms"] = True
    print(ApacheCXFAuditPlugin(args.target, opts).run_audit())
