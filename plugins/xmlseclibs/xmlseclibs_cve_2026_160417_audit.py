#!/usr/bin/env python3
"""
RTMS Audit Plugin — xmlseclibs Cryptographic Signature Verification Audit
Target CVE:
  - CVE-2026-160417 (CVSS v4.0: 9.1, Critical):
    robrichards/xmlseclibs before 3.2.1 and 4.0.0 before 5.0.3 contains an improper
    signature verification vulnerability in XMLSecurityKey::verifySignature() that
    accepts empty or unset HMAC-SHA1 keys, allowing forged signed XML assertions.

Affected & Patched Versions:
  - xmlseclibs < 3.2.1          -> Patched in 3.2.1
  - xmlseclibs 4.0.0 - < 5.0.3  -> Patched in 5.0.3

Strictly read-only passive version compliance check via supplied version (`--version`),
local Composer/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
requests to `/composer.lock`, `/vendor/composer/installed.json`, `/sbom.json`, and
`/version` (default ports 443, 80, 8080, 8443).
Does NOT submit SAML assertions, forge signatures, or modify files.
"""

import argparse
import json
import os
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple, Union

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


TARGET_CVE = "CVE-2026-160417"
CVSS_SCORE = 9.1
DEFAULT_PORTS = (443, 80, 8080, 8443)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_3X: SemVer = (3, 2, 1, ())
BRANCH_4X: SemVer = (4, 0, 0, ())
FIXED_5X: SemVer = (5, 0, 3, ())


def _parse_semver_str(raw: str) -> Optional[SemVer]:
    m = re.match(
        r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$",
        raw.strip(),
    )
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_raw = m.group(4)
    if not pre_raw:
        return (major, minor, patch, ())
    pre_parts: List[Union[int, str]] = []
    for ident in pre_raw.split("."):
        pre_parts.append(int(ident) if ident.isdigit() else ident.lower())
    return (major, minor, patch, tuple(pre_parts))


def format_semver(ver: SemVer) -> str:
    base = f"{ver[0]}.{ver[1]}.{ver[2]}"
    if not ver[3]:
        return base
    return f"{base}-{'.'.join(str(p) for p in ver[3])}"


def compare_semver(a: SemVer, b: SemVer) -> int:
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
        is_int_a = isinstance(part_a, int)
        is_int_b = isinstance(part_b, int)
        if is_int_a and is_int_b:
            return -1 if part_a < part_b else 1
        if is_int_a != is_int_b:
            return -1 if is_int_a else 1
        return -1 if str(part_a) < str(part_b) else 1
    if len(pre_a) == len(pre_b):
        return 0
    return -1 if len(pre_a) < len(pre_b) else 1


def parse_xmlseclibs_version(text: str) -> Optional[SemVer]:
    """
    Parse a robrichards/xmlseclibs version string from composer.lock, installed.json,
    composer.json, CycloneDX/SPDX SBOM, or raw CLI input.
    Examples:
      - '3.2.0' -> (3, 2, 0, ())
      - 'v5.0.2' -> (5, 0, 2, ())
      - 'pkg:composer/robrichards/xmlseclibs@4.1.0' -> (4, 1, 0, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, list):
            for pkg in data:
                if isinstance(pkg, dict) and str(pkg.get("name", "")).lower() == "robrichards/xmlseclibs":
                    parsed = _parse_semver_str(str(pkg.get("version", "")))
                    if parsed is not None:
                        return parsed
        elif isinstance(data, dict):
            if str(data.get("name", "")).lower() == "robrichards/xmlseclibs":
                parsed = _parse_semver_str(str(data.get("version", "")))
                if parsed is not None:
                    return parsed
            for section in ("packages", "packages-dev", "components"):
                items = data.get(section)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        name_val = str(item.get("name", "")).lower()
                        purl_val = str(item.get("purl", "")).lower()
                        if "xmlseclibs" in name_val or "xmlseclibs" in purl_val:
                            parsed = _parse_semver_str(str(item.get("version", "")))
                            if parsed is not None:
                                return parsed
            req = data.get("require")
            if isinstance(req, dict):
                val = str(req.get("robrichards/xmlseclibs", "")).strip()
                m_req = re.search(r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)", val)
                if m_req:
                    parsed = _parse_semver_str(m_req.group(1))
                    if parsed is not None:
                        return parsed
            for key in ("xmlseclibs_version", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "xmlseclibs" in clean.lower()):
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"pkg:composer/robrichards/xmlseclibs@v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r'"robrichards/xmlseclibs"[\s\S]{0,160}?"version"\s*:\s*"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r'"robrichards/xmlseclibs"\s*:\s*"[~^>=<\s]*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r"\bxmlseclibs\s*[:=@ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_xmlseclibs_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate an xmlseclibs SemVer tuple against CVE-2026-160417.
    Affected: < 3.2.1 and 4.0.0 to < 5.0.3.
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_3X) < 0:
        return (
            True,
            "3.2.1",
            (
                f"robrichards/xmlseclibs {disp} (< 3.2.1) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, improper HMAC-SHA1 signature verification in "
                f"XMLSecurityKey::verifySignature()); upgrade to 3.2.1 or 5.0.3+."
            ),
        )

    if compare_semver(ver, BRANCH_4X) < 0:
        return (
            False,
            "3.2.1",
            f"robrichards/xmlseclibs {disp} is patched (>= 3.2.1, < 4.0.0) against {TARGET_CVE}.",
        )

    if compare_semver(ver, FIXED_5X) < 0:
        return (
            True,
            "5.0.3",
            (
                f"robrichards/xmlseclibs {disp} (4.0.0 to < 5.0.3) is vulnerable to {TARGET_CVE} "
                f"(CVSS v4.0: {CVSS_SCORE}, improper HMAC-SHA1 signature verification in "
                f"XMLSecurityKey::verifySignature()); upgrade to 5.0.3 or later."
            ),
        )

    return (
        False,
        "5.0.3",
        f"robrichards/xmlseclibs {disp} is patched (>= 5.0.3) against {TARGET_CVE}.",
    )


def _extract_xmlseclibs_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"simplesamlphp|saml2|onelogin/php-saml|lightsaml", content, re.IGNORECASE):
        indicators["saml_stack_detected"] = "true"
    if re.search(r"XMLSecurityKey|verifySignature|HMAC_SHA1", content, re.IGNORECASE):
        indicators["xml_dsig_api_detected"] = "true"
    return indicators


class XmlseclibsAuditPlugin(BasePlugin):
    name = "xmlseclibs_cve_2026_160417_audit"
    description = (
        "Passive version compliance check for robrichards/xmlseclibs XML signature "
        "verification bypass vulnerability (CVE-2026-160417, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "xmlseclibs XML Signature Verification Audit (CVE-2026-160417)",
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
                if any(tok in str(v).lower() for tok in ("xmlseclibs", "saml", "php", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_path(
        self, path_str: str
    ) -> Tuple[Optional[SemVer], Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        parsed_ver: Optional[SemVer] = None

        if not path_str:
            return None, indicators, evidence

        if os.path.isfile(path_str):
            try:
                with open(path_str, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
                indicators.update(_extract_xmlseclibs_indicators(content))
                if "xmlseclibs" in content.lower():
                    parsed_ver = parse_xmlseclibs_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"xmlseclibs version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        candidate_files = (
            "composer.lock",
            os.path.join("vendor", "composer", "installed.json"),
            os.path.join("vendor", "robrichards", "xmlseclibs", "composer.json"),
            "composer.json",
            "sbom.json",
            "bom.json",
            "cyclonedx.json",
            "spdx.json",
            "inventory.json",
            "inventory.yml",
        )
        for rel_name in candidate_files:
            fpath = os.path.join(path_str, rel_name)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {rel_name}: {e}")
                continue

            indicators.update(_extract_xmlseclibs_indicators(content))

            if "xmlseclibs" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_xmlseclibs_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"xmlseclibs version extracted from {rel_name}: {format_semver(parsed)}"
                    )

        return parsed_ver, indicators, evidence

    def _build_base_urls(
        self, target: str, port: Optional[int], use_https: Optional[bool]
    ) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = (
                "https"
                if (use_https is True or (use_https is None and port in (443, 8443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:8443"]
        if use_https is False:
            return [f"http://{host}:8080", f"http://{host}"]
        return [f"https://{host}", f"http://{host}:8080", f"http://{host}"]

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[SemVer], bool, bool, Dict[str, str], List[str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        lib_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/composer.lock", "/vendor/composer/installed.json", "/sbom.json", "/version"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,text/plain,*/*",
                    },
                )
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(524288).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                indicators.update(_extract_xmlseclibs_indicators(body))

                if "xmlseclibs" in body.lower():
                    lib_detected = True
                    parsed = parse_xmlseclibs_version(body)
                    if parsed is not None:
                        evidence.append(f"Extracted xmlseclibs version from passive GET {url}")
                        return parsed, True, True, indicators, evidence

        return None, service_responsive, lib_detected, indicators, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("xmlseclibs_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.exists(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        lib_detected = False
        parsed: Optional[SemVer] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_xmlseclibs_version(str(raw_version))
        elif project_dir:
            parsed, indicators, scan_ev = self._scan_local_path(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, lib_detected, indicators, probe_ev = (
                self._probe_http_endpoints(self.target, timeout, port, use_https)
            )
            evidence.extend(probe_ev)

        if not parsed:
            finding = (
                "robrichards/xmlseclibs reference detected, but exact version could not be parsed."
                if lib_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no Composer lockfile or SBOM exposing xmlseclibs was found. Supply `--version` or `--project-dir`."
                    if service_responsive
                    else "Could not passively determine xmlseclibs version. Supply `--version` or inspect local Composer manifests via `--project-dir`."
                )
            )
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": [TARGET_CVE],
                "severity": "MEDIUM" if lib_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": "Upgrade robrichards/xmlseclibs to 3.2.1 (3.x) or 5.0.3+ (4.x/5.x).",
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_xmlseclibs_version(parsed)
        ver_display = format_semver(parsed)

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
                "remediation": f"Upgrade robrichards/xmlseclibs immediately to {fixed} or later via Composer.",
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
        description="xmlseclibs XML Signature Verification Compliance Audit (CVE-2026-160417)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target PHP project directory, composer.lock/SBOM file, or service URL",
    )
    parser.add_argument(
        "--version",
        dest="xmlseclibs_version",
        help="Override detected xmlseclibs version (e.g. 3.2.0 or 5.0.2)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local PHP project directory or composer.lock/SBOM path",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.xmlseclibs_version:
        opts["xmlseclibs_version"] = args.xmlseclibs_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(XmlseclibsAuditPlugin(args.target, opts).run_audit())
