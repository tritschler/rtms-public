#!/usr/bin/env python3
"""
RTMS Audit Plugin — Joomla! Extensions (VikAppointments / JoomGrabber / Dropfiles) Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-141957 (CVSS v4.0: 9.5, Critical): Unrestricted file upload in custom
    fields in VikAppointments extension for Joomla! (`1.0.0` through `1.7.11`).
  - CVE-2026-141960 (CVSS v4.0: 9.3, Critical): Improper SQL query input validation
    in front-end rating filters in VikAppointments extension for Joomla! (`1.0.0` through `1.7.9`).
  - CVE-2026-136772 (CVSS v4.0: 9.5, Critical): Unrestricted file upload / saving
    without extension restriction in JoomGrabber extension for Joomla! (`1.0.0` through `6.1.7`).
  - CVE-2026-141215 (CVSS v4.0: 9.0, Critical): Missing file extension validation
    in chunked upload handler in Dropfiles extension for Joomla! (`1.0.0` through `6.5.15`).

Strictly read-only passive version check via public Joomla! extension XML manifests
(`/administrator/components/com_<ext>/<ext>.xml`) or supplied extension/version strings.
Does NOT submit forms, upload files, or send SQL payloads.
"""

import argparse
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


JOOMLA_EXTENSION_CVES: List[str] = [
    "CVE-2026-141957",
    "CVE-2026-141960",
    "CVE-2026-136772",
    "CVE-2026-141215",
]

EXTENSION_SPECS: Dict[str, Dict[str, object]] = {
    "vikappointments": {
        "display_name": "VikAppointments (extensionsforjoomla.com)",
        "manifest_paths": [
            "/administrator/components/com_vikappointments/vikappointments.xml",
            "/components/com_vikappointments/vikappointments.xml",
        ],
        "fixed_version": "1.7.12",
    },
    "joomgrabber": {
        "display_name": "JoomGrabber (joomboost.com)",
        "manifest_paths": [
            "/administrator/components/com_joomgrabber/joomgrabber.xml",
            "/components/com_joomgrabber/joomgrabber.xml",
        ],
        "fixed_version": "6.1.8",
    },
    "dropfiles": {
        "display_name": "Dropfiles (joomunited.com)",
        "manifest_paths": [
            "/administrator/components/com_dropfiles/dropfiles.xml",
            "/components/com_dropfiles/dropfiles.xml",
        ],
        "fixed_version": "6.5.16",
    },
}


def parse_joomla_extension_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Joomla! extension version string from an XML manifest or raw string
    into (major, minor, patch).
    """
    if not text:
        return None
    patterns = [
        r"<version>\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:-[A-Za-z0-9._-]+)?\s*</version>",
        r'(?:version|ver)\s*[:=]\s*["\']?v?(\d+)\.(\d+)(?:\.(\d+))?',
        r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:-[A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def parse_extension_version_spec(raw: str) -> Tuple[Optional[str], Optional[Tuple[int, int, int]]]:
    """
    Parse a combined string such as 'vikappointments:1.7.11', 'joomgrabber=6.1.7',
    or 'dropfiles 6.5.15' into (extension_key, (major, minor, patch)).
    """
    if not raw:
        return None, None
    clean = raw.strip()
    m = re.match(
        r"^(vikappointments|joomgrabber|dropfiles)\s*[:=/\s]\s*v?(\d+)\.(\d+)(?:\.(\d+))?$",
        clean,
        re.IGNORECASE,
    )
    if m:
        return m.group(1).lower(), (int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))
    return None, parse_joomla_extension_version(clean)


def evaluate_joomla_extension(
    extension: str,
    version: Tuple[int, int, int],
) -> Tuple[bool, List[str], float, str, str]:
    """
    Evaluate a Joomla! extension version against CVE-2026-141957, CVE-2026-141960,
    CVE-2026-136772, and CVE-2026-141215.
    Returns (is_vulnerable, matched_cves, max_cvss, fixed_version, reason).
    """
    ext = extension.strip().lower()
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if ext == "vikappointments":
        matched: List[str] = []
        max_cvss = 0.0
        if (1, 0, 0) <= version <= (1, 7, 11):
            matched.append("CVE-2026-141957")
            max_cvss = max(max_cvss, 9.5)
        if (1, 0, 0) <= version <= (1, 7, 9):
            matched.append("CVE-2026-141960")
            max_cvss = max(max_cvss, 9.3)
        if matched:
            return (
                True,
                matched,
                max_cvss,
                "1.7.12",
                f"Joomla! VikAppointments {ver_str} is affected by {', '.join(matched)} (fixed in 1.7.12+).",
            )
        return (
            False,
            [],
            0.0,
            "1.7.12",
            f"Joomla! VikAppointments {ver_str} is outside the affected ranges (1.0.0–1.7.11).",
        )

    if ext == "joomgrabber":
        if (1, 0, 0) <= version <= (6, 1, 7):
            return (
                True,
                ["CVE-2026-136772"],
                9.5,
                "6.1.8",
                f"Joomla! JoomGrabber {ver_str} (1.0.0–6.1.7) is affected by CVE-2026-136772 (fixed in 6.1.8+).",
            )
        return (
            False,
            [],
            0.0,
            "6.1.8",
            f"Joomla! JoomGrabber {ver_str} is outside the affected range (1.0.0–6.1.7).",
        )

    if ext == "dropfiles":
        if (1, 0, 0) <= version <= (6, 5, 15):
            return (
                True,
                ["CVE-2026-141215"],
                9.0,
                "6.5.16",
                f"Joomla! Dropfiles {ver_str} (1.0.0–6.5.15) is affected by CVE-2026-141215 (fixed in 6.5.16+).",
            )
        return (
            False,
            [],
            0.0,
            "6.5.16",
            f"Joomla! Dropfiles {ver_str} is outside the affected range (1.0.0–6.5.15).",
        )

    return False, [], 0.0, "", f"Unsupported Joomla! extension '{extension}'."


class JoomlaExtensionsAuditPlugin(BasePlugin):
    name = "joomla_extensions_cve_2026_141957_audit"
    description = (
        "Passive version compliance check for Joomla! extensions VikAppointments, "
        "JoomGrabber, and Dropfiles (CVE-2026-141957 / CVE-2026-141960 / "
        "CVE-2026-136772 / CVE-2026-141215, CVSS 9.5)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "joomla_extensions_cve_2026_141957_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": ", ".join(JOOMLA_EXTENSION_CVES),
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

    def _probe_extensions(self, base_url: str, timeout: int) -> Tuple[Dict[str, Tuple[int, int, int]], List[str]]:
        detected: Dict[str, Tuple[int, int, int]] = {}
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for ext_key, spec in EXTENSION_SPECS.items():
            paths = spec["manifest_paths"]
            assert isinstance(paths, list)
            for path in paths:
                url = f"{base_url}{path}"
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/xml,text/xml,*/*",
                    },
                    method="GET",
                )
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except Exception as e:
                    evidence.append(f"HTTP probe {url} failed: {e}")
                    continue

                if "<extension" not in body.lower() and ext_key not in body.lower():
                    continue
                parsed = parse_joomla_extension_version(body)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    detected[ext_key] = parsed
                    evidence.append(f"Detected {spec['display_name']} {ver_str} via {path}")
                    break
        return detected, evidence

    def _collect_supplied_versions(self) -> Tuple[Dict[str, Tuple[int, int, int]], List[str], Optional[str]]:
        detected: Dict[str, Tuple[int, int, int]] = {}
        evidence: List[str] = []

        for ext_key in EXTENSION_SPECS:
            raw_ext_ver = self.options.get(f"{ext_key}_version")
            if raw_ext_ver:
                parsed = parse_joomla_extension_version(str(raw_ext_ver))
                if not parsed:
                    return {}, evidence, f"Unrecognized version format for {ext_key}: '{raw_ext_ver}'."
                detected[ext_key] = parsed
                evidence.append(f"Using supplied {ext_key}_version option: {raw_ext_ver}")

        raw_version = self.options.get("version") or self.options.get("extension_version")
        supplied_ext = str(self.options.get("extension") or "").strip().lower()
        if raw_version:
            ext_from_spec, parsed = parse_extension_version_spec(str(raw_version))
            ext_key = ext_from_spec or supplied_ext
            if not ext_key or ext_key not in EXTENSION_SPECS:
                return (
                    {},
                    evidence,
                    (
                        f"Ambiguous Joomla! extension for version '{raw_version}'. "
                        "Specify --extension <vikappointments|joomgrabber|dropfiles> or use "
                        "'--version vikappointments:1.7.11'."
                    ),
                )
            if not parsed:
                return {}, evidence, f"Unrecognized Joomla! extension version format: '{raw_version}'."
            detected[ext_key] = parsed
            evidence.append(f"Using supplied version option for {ext_key}: {raw_version}")

        return detected, evidence, None

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        detected, evidence, err_msg = self._collect_supplied_versions()

        if err_msg:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(JOOMLA_EXTENSION_CVES),
                "severity": "INFO",
                "finding": err_msg,
                "remediation": (
                    "Update affected Joomla! extensions: VikAppointments >= 1.7.12, "
                    "JoomGrabber >= 6.1.8, Dropfiles >= 6.5.16."
                ),
                "evidence": evidence,
            }

        if not detected and self.target:
            detected, probe_ev = self._probe_extensions(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not detected:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(JOOMLA_EXTENSION_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively detect VikAppointments, JoomGrabber, or Dropfiles "
                    "XML manifests on target (provide --extension and --version to check an inventory entry)."
                ),
                "remediation": (
                    "Ensure installed Joomla! extensions are patched: VikAppointments >= 1.7.12, "
                    "JoomGrabber >= 6.1.8, Dropfiles >= 6.5.16."
                ),
                "evidence": evidence,
            }

        vuln_cves: List[str] = []
        vuln_reasons: List[str] = []
        safe_reasons: List[str] = []
        detected_versions: Dict[str, str] = {}
        fixed_versions: List[str] = []
        max_cvss = 0.0

        for ext_key, ver_tuple in detected.items():
            ver_str = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"
            detected_versions[ext_key] = ver_str
            is_vuln, matched_cves, cvss_score, fixed_ver, reason = evaluate_joomla_extension(ext_key, ver_tuple)
            if is_vuln:
                for c in matched_cves:
                    if c not in vuln_cves:
                        vuln_cves.append(c)
                max_cvss = max(max_cvss, cvss_score)
                vuln_reasons.append(reason)
                fixed_versions.append(f"{ext_key} >= {fixed_ver}")
            else:
                safe_reasons.append(reason)

        ver_summary = ", ".join(f"{k}:{v}" for k, v in detected_versions.items())
        if vuln_cves:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": vuln_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_version": ver_summary,
                "fixed_version": ", ".join(fixed_versions),
                "finding": " ".join(vuln_reasons),
                "remediation": f"Upgrade affected Joomla! extension(s) immediately: {', '.join(fixed_versions)}.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(JOOMLA_EXTENSION_CVES),
            "severity": "NONE",
            "detected_version": ver_summary,
            "fixed_version": "VikAppointments >= 1.7.12, JoomGrabber >= 6.1.8, Dropfiles >= 6.5.16",
            "finding": " ".join(safe_reasons),
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Joomla! Extensions (VikAppointments / JoomGrabber / Dropfiles) Passive Compliance Audit"
    )
    parser.add_argument("--target", required=True, help="Target Joomla! URL or hostname")
    parser.add_argument(
        "--extension",
        choices=["vikappointments", "joomgrabber", "dropfiles"],
        help="Extension name when passing a bare --version value",
    )
    parser.add_argument(
        "--version",
        dest="version",
        help="Override detected version (e.g. 'vikappointments:1.7.11' or '1.7.11' with --extension)",
    )
    parser.add_argument("--vikappointments-version", dest="vikappointments_version", help="VikAppointments version")
    parser.add_argument("--joomgrabber-version", dest="joomgrabber_version", help="JoomGrabber version")
    parser.add_argument("--dropfiles-version", dest="dropfiles_version", help="Dropfiles version")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.extension:
        opts["extension"] = args.extension
    if args.version:
        opts["version"] = args.version
    if args.vikappointments_version:
        opts["vikappointments_version"] = args.vikappointments_version
    if args.joomgrabber_version:
        opts["joomgrabber_version"] = args.joomgrabber_version
    if args.dropfiles_version:
        opts["dropfiles_version"] = args.dropfiles_version
    print(JoomlaExtensionsAuditPlugin(args.target, opts).run_audit())
