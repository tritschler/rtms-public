#!/usr/bin/env python3
"""
RTMS Audit Plugin — ITfoxtec.Identity.Saml2 Signature Verification Audit
Target CVE:
  - CVE-2026-160694 (CVSS v3.1: 9.1, Critical):
    ITfoxtec.Identity.Saml2 before 4.23.1 verifies the signature of an HTTP-Redirect
    binding message over a query string rebuilt by its own regex-based parser, but
    reads the SAML message itself from the web framework's parsed query collection.
    The ASP.NET Core (MvcCore) and .NET Framework (Mvc) packages are affected.

Affected & Patched Versions:
  - ITfoxtec.Identity.Saml2 (and MvcCore / Mvc packages) < 4.23.1 -> Patched in 4.23.1+

Strictly read-only passive version compliance check via supplied version (`--version`),
local .NET project/SBOM inspection (`--project-dir`), or non-intrusive HTTP/HTTPS `GET`
inspection of `/sbom.json`, `/version`, `/health`, `/metrics`, `/Saml/Metadata`,
`/Auth/Metadata`, and `/Metadata` (default ports 443, 5000, 5001, 8080, 80, 8443).
Does NOT submit SAML assertions, craft forged messages, or modify files.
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


TARGET_CVE = "CVE-2026-160694"
CVSS_SCORE = 9.1
DEFAULT_PORTS = (443, 5000, 5001, 8080, 80, 8443)

SemVer = Tuple[int, int, int, Tuple[Union[int, str], ...]]
FIXED_VERSION: SemVer = (4, 23, 1, ())
FIXED_VERSION_STR = "4.23.1"

PACKAGE_NAMES = (
    "itfoxtec.identity.saml2",
    "itfoxtec.identity.saml2.mvccore",
    "itfoxtec.identity.saml2.mvc",
)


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


def parse_itfoxtec_saml2_version(text: str) -> Optional[SemVer]:
    """
    Parse an ITfoxtec.Identity.Saml2 NuGet package version from .csproj,
    Directory.Packages.props, packages.config, packages.lock.json, *.deps.json,
    CycloneDX/SPDX SBOM, or CLI input.
    Examples:
      - '4.23.0' -> (4, 23, 0, ())
      - 'v4.23.1' -> (4, 23, 1, ())
      - '<PackageReference Include="ITfoxtec.Identity.Saml2.MvcCore" Version="4.22.0" />' -> (4, 22, 0, ())
      - 'pkg:nuget/ITfoxtec.Identity.Saml2@4.23.0' -> (4, 23, 0, ())
    """
    if not text:
        return None

    clean = text.strip()

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            for section in ("components", "packages"):
                items = data.get(section)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        name_val = str(item.get("name", "")).lower()
                        purl_val = str(item.get("purl", "")).lower()
                        if name_val in PACKAGE_NAMES or any(
                            f"pkg:nuget/{pkg}@" in purl_val for pkg in PACKAGE_NAMES
                        ):
                            parsed = _parse_semver_str(str(item.get("version", "")))
                            if parsed is not None:
                                return parsed

            deps = data.get("dependencies")
            if isinstance(deps, dict):
                for target_deps in deps.values():
                    if isinstance(target_deps, dict):
                        for pkg_name, pkg_meta in target_deps.items():
                            if pkg_name.lower() in PACKAGE_NAMES and isinstance(pkg_meta, dict):
                                ver_str = str(
                                    pkg_meta.get("resolved") or pkg_meta.get("requested") or ""
                                )
                                parsed = _parse_semver_str(ver_str)
                                if parsed is not None:
                                    return parsed

            for key in ("itfoxtec_saml2_version", "saml2_version", "version"):
                val = str(data.get(key, "")).strip()
                if val and (key != "version" or "itfoxtec" in clean.lower()):
                    parsed = _parse_semver_str(val)
                    if parsed is not None:
                        return parsed
    except Exception:
        pass

    patterns = [
        r"pkg:nuget/ITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?@v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r'"ITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r'Include=["\']ITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?["\'][^>]*Version=["\']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["\']',
        r'id=["\']ITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?["\'][^>]*version=["\']v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)["\']',
        r'"ITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?"\s*:\s*\{[^}]*"resolved"\s*:\s*"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"',
        r"\bITfoxtec\.Identity\.Saml2(?:\.MvcCore|\.Mvc)?\s*[:=@/ ]+\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)",
        r"^\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            parsed = _parse_semver_str(m.group(1))
            if parsed is not None:
                return parsed
    return None


def evaluate_itfoxtec_saml2_version(ver: SemVer) -> Tuple[bool, str, str]:
    """
    Evaluate an ITfoxtec.Identity.Saml2 SemVer tuple against CVE-2026-160694 (< 4.23.1).
    Returns (is_vulnerable, fixed_version, reason).
    """
    disp = format_semver(ver)

    if compare_semver(ver, FIXED_VERSION) < 0:
        return (
            True,
            FIXED_VERSION_STR,
            (
                f"ITfoxtec.Identity.Saml2 {disp} (< {FIXED_VERSION_STR}) is vulnerable to {TARGET_CVE} "
                f"(CVSS v3.1: {CVSS_SCORE}, HTTP-Redirect binding SAML signature verification "
                f"parser mismatch allowing authentication bypass); upgrade ITfoxtec.Identity.Saml2 "
                f"(including MvcCore/Mvc packages) to {FIXED_VERSION_STR} or later."
            ),
        )

    return (
        False,
        FIXED_VERSION_STR,
        f"ITfoxtec.Identity.Saml2 {disp} is patched (>= {FIXED_VERSION_STR}) against {TARGET_CVE}.",
    )


def _extract_saml2_indicators(content: str) -> Dict[str, str]:
    indicators: Dict[str, str] = {}
    if re.search(r"ITfoxtec\.Identity\.Saml2\.MvcCore", content, re.IGNORECASE):
        indicators["itfoxtec_mvccore_detected"] = "true"
    if re.search(r"ITfoxtec\.Identity\.Saml2\.Mvc\b", content, re.IGNORECASE):
        indicators["itfoxtec_mvc_detected"] = "true"
    if re.search(r"HTTP-Redirect|urn:oasis:names:tc:SAML:2\.0:bindings:HTTP-Redirect", content, re.IGNORECASE):
        indicators["saml_http_redirect_binding_detected"] = "true"
    return indicators


class ITfoxtecIdentitySaml2AuditPlugin(BasePlugin):
    name = "itfoxtec_identity_saml2_cve_2026_160694_audit"
    description = (
        "Passive version compliance check for ITfoxtec.Identity.Saml2 HTTP-Redirect "
        "SAML signature verification vulnerability (CVE-2026-160694, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "ITfoxtec.Identity.Saml2 Signature Verification Audit (CVE-2026-160694)",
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
                if any(tok in str(v).lower() for tok in ("saml", "itfoxtec", "dotnet", "kestrel", "http", "https")):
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
                indicators.update(_extract_saml2_indicators(content))
                if "itfoxtec" in content.lower() or os.path.basename(path_str).upper() == "VERSION":
                    parsed_ver = parse_itfoxtec_saml2_version(content)
                    if parsed_ver is not None:
                        evidence.append(
                            f"ITfoxtec.Identity.Saml2 version extracted from {os.path.basename(path_str)}: {format_semver(parsed_ver)}"
                        )
            except Exception as e:
                evidence.append(f"Read-only file scan failed on {path_str}: {e}")
            return parsed_ver, indicators, evidence

        if not os.path.isdir(path_str):
            return None, indicators, evidence

        static_candidates = [
            "Directory.Packages.props",
            "packages.lock.json",
            "packages.config",
            "sbom.json",
            "bom.json",
            "cyclonedx.json",
            "spdx.json",
            "appsettings.json",
            "appsettings.Production.json",
            "VERSION",
            ".env",
            "inventory.json",
            "inventory.yml",
        ]
        try:
            for entry in sorted(os.listdir(path_str)):
                if entry.endswith((".csproj", ".deps.json")) and entry not in static_candidates:
                    static_candidates.insert(0, entry)
        except Exception:
            pass

        for fname in static_candidates:
            fpath = os.path.join(path_str, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(2097152)
            except Exception as e:
                evidence.append(f"Read-only scan failed on {fname}: {e}")
                continue

            indicators.update(_extract_saml2_indicators(content))

            if fname != "VERSION" and "itfoxtec" not in content.lower():
                continue

            if parsed_ver is None:
                parsed = parse_itfoxtec_saml2_version(content)
                if parsed is not None:
                    parsed_ver = parsed
                    evidence.append(
                        f"ITfoxtec.Identity.Saml2 version extracted from {fname}: {format_semver(parsed)}"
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
                if (use_https is True or (use_https is None and port in (443, 5001, 8443)))
                else "http"
            )
            return [f"{scheme}://{host}:{port}"]
        if use_https is True:
            return [f"https://{host}", f"https://{host}:5001"]
        if use_https is False:
            return [f"http://{host}:5000", f"http://{host}:8080", f"http://{host}"]
        return [f"https://{host}", f"http://{host}:5000", f"http://{host}:8080", f"http://{host}"]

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

        paths = (
            "/sbom.json",
            "/version",
            "/health",
            "/metrics",
            "/Saml/Metadata",
            "/Auth/Metadata",
            "/Metadata",
        )

        for base in self._build_base_urls(target, port, use_https):
            for path in paths:
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={
                        "User-Agent": "RTMS-Compliance-Audit/1.0",
                        "Accept": "application/json,application/xml,text/plain,*/*",
                    },
                )
                body = ""
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        body = resp.read(262144).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    try:
                        body = e.read(32768).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                if "itfoxtec" in body.lower():
                    lib_detected = True

                indicators.update(_extract_saml2_indicators(body))

                if lib_detected:
                    parsed = parse_itfoxtec_saml2_version(body)
                    if parsed is not None:
                        evidence.append(
                            f"Extracted ITfoxtec.Identity.Saml2 version from passive GET {url}"
                        )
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
        raw_version = self.options.get("itfoxtec_version") or self.options.get("version")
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
            parsed = parse_itfoxtec_saml2_version(str(raw_version))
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
                "ITfoxtec.Identity.Saml2 reference detected, but exact version was not passively disclosed. "
                "Supply `--version` or inspect local .NET manifests/SBOM via `--project-dir`."
                if lib_detected
                else (
                    "HTTP/HTTPS endpoint responsive, but no ITfoxtec.Identity.Saml2 package metadata observed."
                    if service_responsive
                    else "Could not passively determine ITfoxtec.Identity.Saml2 version."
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
                "remediation": (
                    f"Upgrade ITfoxtec.Identity.Saml2 (MvcCore/Mvc) packages to "
                    f"{FIXED_VERSION_STR} or later."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        vuln, fixed, reason = evaluate_itfoxtec_saml2_version(parsed)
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
                "remediation": (
                    f"Upgrade ITfoxtec.Identity.Saml2 NuGet packages (MvcCore/Mvc) immediately "
                    f"to {fixed} or later and rebuild/redeploy affected .NET services."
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
        description="ITfoxtec.Identity.Saml2 Signature Verification Audit (CVE-2026-160694)"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target .NET Service URL, hostname/IP, or local project directory",
    )
    parser.add_argument(
        "--version",
        dest="itfoxtec_version",
        help="Override detected ITfoxtec.Identity.Saml2 version (e.g. 4.23.0)",
    )
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument(
        "--project-dir",
        dest="project_dir",
        help="Optional local .NET project directory or SBOM file",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.itfoxtec_version:
        opts["itfoxtec_version"] = args.itfoxtec_version
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(ITfoxtecIdentitySaml2AuditPlugin(args.target, opts).run_audit())
