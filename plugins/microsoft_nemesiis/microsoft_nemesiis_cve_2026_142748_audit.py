#!/usr/bin/env python3
"""
RTMS Audit Plugin — Microsoft .NET Framework / IIS "NemesIIS" Compliance Audit
Target CVE:
  - CVE-2026-142748 (CVSS v3.1: 9.8, Critical): Pre-authentication remote code execution
    in the ASP.NET runtime compilation pipeline (System.Web) on Microsoft .NET Framework
    hosted on Internet Information Services (IIS). Widely tracked as "NemesIIS" and
    exploited by self-propagating worms starting in December 2026 (CERTFR-2026-ALE-020).

Affected Versions (Fixed by Microsoft December 8, 2026 .NET Framework Security Updates):
  - Microsoft .NET Framework 3.5
  - Microsoft .NET Framework 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8, and 4.8.1
  - (.NET Core and .NET 5+ are NOT affected by CVE-2026-142748)

Strictly read-only passive compliance check via supplied version/patch metadata (`--version`,
`--patch-date`), local inventory/manifest inspection (`--project-dir`), or non-intrusive
HTTP/HTTPS `GET /` header inspection (`Server`, `X-Powered-By`, `X-AspNet-Version`).
Does NOT send crafted ASP.NET compilation requests, authentication attempts, or payloads.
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


TARGET_CVE = "CVE-2026-142748"
CVSS_SCORE = 9.8
PATCH_RELEASE_DATE = "2026-12-08"
AFFECTED_NETFX_VERSIONS = {
    (3, 5),
    (4, 6, 2),
    (4, 7),
    (4, 7, 0),
    (4, 7, 1),
    (4, 7, 2),
    (4, 8),
    (4, 8, 0),
    (4, 8, 1),
}
DEFAULT_PORTS = (80, 443, 8080, 8443)


def _extract_patch_date(text: str) -> Optional[str]:
    m = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text or "")
    return m.group(1) if m else None


def _is_dotnet_core_or_modern(text: str) -> bool:
    return bool(
        re.search(
            r"(?:\.net\s*core|\.net\s+(?:[5-9]|1\d)\.\d+)",
            text or "",
            re.IGNORECASE,
        )
    )


def parse_netfx_version(text: str) -> Optional[Dict[str, object]]:
    """
    Parse Microsoft .NET Framework version & patch metadata from text or JSON.
    Returns dict: {runtime, version_tuple, version_str, patch_date, is_netfx}, or None.
    """
    if not text or not text.strip():
        return None

    clean = text.strip()
    patch_date = _extract_patch_date(clean)

    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            pd = str(data.get("patch_date") or data.get("last_patch_date") or "").strip()
            if pd:
                patch_date = _extract_patch_date(pd) or patch_date
            for key in ("dotnet_framework_version", "netfx_version", "runtime_version", "version"):
                val = str(data.get(key, "")).strip()
                if val:
                    parsed = parse_netfx_version(val)
                    if parsed:
                        if patch_date:
                            parsed["patch_date"] = patch_date
                        if data.get("patched") is True and not parsed.get("patch_date"):
                            parsed["patch_date"] = PATCH_RELEASE_DATE
                        return parsed
    except Exception:
        pass

    if _is_dotnet_core_or_modern(clean):
        m_mod = re.search(r"\.net\s*(?:core\s*)?v?(\d+\.\d+(?:\.\d+)?)", clean, re.IGNORECASE)
        ver_str = m_mod.group(1) if m_mod else "modern"
        return {
            "runtime": "dotnet-modern",
            "version_tuple": None,
            "version_str": f".NET {ver_str}",
            "patch_date": patch_date,
            "is_netfx": False,
        }

    # Explicit X-AspNet-Version header values (e.g. 4.0.30319 / 2.0.50727)
    m_aspnet = re.search(r"\b(4\.0\.30319|2\.0\.50727)\b", clean)
    if m_aspnet:
        hdr_ver = m_aspnet.group(1)
        return {
            "runtime": "netfx-header",
            "version_tuple": (4, 0) if hdr_ver.startswith("4.") else (3, 5),
            "version_str": f"ASP.NET {hdr_ver}",
            "patch_date": patch_date,
            "is_netfx": True,
        }

    # Named .NET Framework version (3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8, 4.8.1)
    m_named = re.search(
        r"(?:\.net\s*framework|netfx)\s*v?(\d+\.\d+(?:\.\d+)?)",
        clean,
        re.IGNORECASE,
    )
    if m_named:
        vstr = m_named.group(1)
        parts = tuple(int(p) for p in vstr.split("."))
        return {
            "runtime": "netfx",
            "version_tuple": parts,
            "version_str": f".NET Framework {vstr}",
            "patch_date": patch_date,
            "is_netfx": True,
        }

    m_raw = re.match(r"^\s*v?(\d+\.\d+(?:\.\d+)?)(?:\s|$)", clean)
    if m_raw:
        vstr = m_raw.group(1)
        parts = tuple(int(p) for p in vstr.split("."))
        if parts[0] >= 5:
            return {
                "runtime": "dotnet-modern",
                "version_tuple": parts,
                "version_str": f".NET {vstr}",
                "patch_date": patch_date,
                "is_netfx": False,
            }
        return {
            "runtime": "netfx",
            "version_tuple": parts,
            "version_str": f".NET Framework {vstr}",
            "patch_date": patch_date,
            "is_netfx": True,
        }

    return None


def evaluate_nemesiis_compliance(
    parsed: Dict[str, object], patch_date_override: Optional[str] = None
) -> Tuple[str, str, str]:
    """
    Evaluate NemesIIS (CVE-2026-142748) compliance.
    Returns (status, fixed_baseline, reason), where status is 'Vulnerable', 'OK', or 'Inconclusive'.
    """
    baseline = f"Microsoft December 2026 .NET Framework Security Update (>= {PATCH_RELEASE_DATE}) + reboot"
    ver_str = str(parsed.get("version_str", "unknown"))
    runtime = str(parsed.get("runtime", ""))
    is_netfx = bool(parsed.get("is_netfx", True))
    vt = parsed.get("version_tuple")
    effective_patch_date = patch_date_override or parsed.get("patch_date")

    if not is_netfx or runtime == "dotnet-modern":
        return (
            "OK",
            baseline,
            f"{ver_str} (.NET Core / .NET 5+) is not affected by {TARGET_CVE} (NemesIIS).",
        )

    if effective_patch_date and str(effective_patch_date) >= PATCH_RELEASE_DATE:
        return (
            "OK",
            baseline,
            (
                f"{ver_str} has December 2026 security updates applied "
                f"(patch date {effective_patch_date} >= {PATCH_RELEASE_DATE}) against {TARGET_CVE}."
            ),
        )

    if runtime == "netfx-header":
        return (
            "Inconclusive",
            baseline,
            (
                f"Detected {ver_str} passively via HTTP headers, which maps to Microsoft .NET Framework "
                f"affected branches but cannot prove patch level. Verify December 2026 security updates "
                f"(>= {PATCH_RELEASE_DATE}) and reboot status."
            ),
        )

    if isinstance(vt, tuple) and vt in AFFECTED_NETFX_VERSIONS:
        patch_note = (
            f" (reported patch date {effective_patch_date} < {PATCH_RELEASE_DATE})"
            if effective_patch_date
            else " (no December 2026 security update confirmed)"
        )
        return (
            "Vulnerable",
            baseline,
            (
                f"{ver_str}{patch_note} is vulnerable to {TARGET_CVE} / NemesIIS "
                f"(CVSS v3.1: {CVSS_SCORE}), a critical unauthenticated RCE in ASP.NET runtime "
                f"compilation actively exploited by self-propagating worms."
            ),
        )

    return (
        "Inconclusive",
        baseline,
        f"Detected {ver_str}; confirm .NET Framework patch level against {baseline}.",
    )


class MicrosoftNemesIisAuditPlugin(BasePlugin):
    name = "microsoft_nemesiis_cve_2026_142748_audit"
    description = (
        "Passive version & header compliance check for Microsoft .NET Framework / IIS "
        "NemesIIS RCE (CVE-2026-142748, CVSS 9.8, actively exploited wormable flaw)"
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
                s = str(v).lower()
                if any(tok in s for tok in ("iis", "microsoft-iis", "asp.net", "http", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(self, base_dir: str) -> Tuple[Optional[Dict[str, object]], List[str]]:
        evidence: List[str] = []
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence

        candidate_files = (
            "dotnet-info.json",
            "windows-updates.json",
            "inventory.json",
            "inventory.yml",
            "inventory.yaml",
            "sbom.json",
            "systeminfo.txt",
            "hotfixes.txt",
            "web.config",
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

            if fname.lower() == "web.config":
                if "machinekey" in content.lower():
                    evidence.append("web.config contains <machineKey> element (rotate keys if exposed prior to patching)")
                m_tf = re.search(r"targetFramework=[\"'](\d+\.\d+(?:\.\d+)?)[\"']", content, re.IGNORECASE)
                if m_tf:
                    parsed = parse_netfx_version(f".NET Framework {m_tf.group(1)}")
                    if parsed:
                        evidence.append(f"Extracted targetFramework from web.config: {parsed['version_str']}")
                        return parsed, evidence
                continue

            parsed = parse_netfx_version(content)
            if parsed:
                evidence.append(f"Extracted .NET runtime metadata from {fname}: {parsed['version_str']}")
                return parsed, evidence

        return None, evidence

    def _build_base_urls(self, target: str, port: Optional[int], use_https: Optional[bool]) -> List[str]:
        clean = target.strip().rstrip("/")
        if clean.startswith(("http://", "https://")):
            return [clean]
        host = clean.split("/", 1)[0]
        if port is not None:
            scheme = "https" if (use_https is True or (use_https is None and port in (443, 8443))) else "http"
            return [f"{scheme}://{host}:{port}"]
        if use_https is False:
            return [f"http://{host}"]
        return [f"https://{host}", f"http://{host}"]

    def _probe_http_headers(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool]
    ) -> Tuple[Optional[Dict[str, object]], bool, bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        iis_detected = False
        aspnet_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            url = f"{base}/"
            req = urllib.request.Request(
                url,
                method="GET",
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "text/html,*/*"},
            )
            headers: Dict[str, str] = {}
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in resp.headers.items()}
            except urllib.error.HTTPError as e:
                service_responsive = True
                headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            except Exception as e:
                evidence.append(f"Passive GET {url} failed: {e}")
                continue

            server_hdr = headers.get("server", "")
            powered_hdr = headers.get("x-powered-by", "")
            aspnet_hdr = headers.get("x-aspnet-version", "")

            if server_hdr:
                evidence.append(f"{url} Server: {server_hdr}")
                if "iis" in server_hdr.lower():
                    iis_detected = True
            if powered_hdr:
                evidence.append(f"{url} X-Powered-By: {powered_hdr}")
                if "asp.net" in powered_hdr.lower():
                    aspnet_detected = True
            if aspnet_hdr:
                evidence.append(f"{url} X-AspNet-Version: {aspnet_hdr}")
                aspnet_detected = True
                parsed = parse_netfx_version(aspnet_hdr)
                if parsed:
                    return parsed, True, iis_detected, True, evidence

            if iis_detected or aspnet_detected:
                return None, True, iis_detected, aspnet_detected, evidence

        return None, service_responsive, iis_detected, aspnet_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        raw_version = self.options.get("netfx_version") or self.options.get("version")
        patch_date_opt = self.options.get("patch_date")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        service_responsive = False
        iis_detected = False
        aspnet_detected = False
        parsed: Optional[Dict[str, object]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_netfx_version(str(raw_version))
        elif project_dir:
            parsed, scan_ev = self._scan_local_dir(str(project_dir))
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, iis_detected, aspnet_detected, probe_ev = self._probe_http_headers(
                self.target, timeout, port, use_https
            )
            evidence.extend(probe_ev)

        if not parsed:
            if iis_detected or aspnet_detected:
                finding = (
                    "Microsoft IIS / ASP.NET endpoint detected passively, but exact .NET Framework "
                    "patch level cannot be verified over HTTP alone. Confirm December 8, 2026 "
                    "security updates and full reboot on the host."
                )
                severity = "HIGH"
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no Microsoft IIS or ASP.NET headers observed."
                severity = "INFO"
            else:
                finding = "Could not passively determine Microsoft .NET Framework / IIS exposure."
                severity = "INFO"

            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": severity,
                "service_responsive": service_responsive,
                "iis_detected": iis_detected,
                "aspnet_detected": aspnet_detected,
                "finding": finding,
                "remediation": (
                    "Apply Microsoft December 2026 .NET Framework security updates (>= 2026-12-08), "
                    "reboot the server, inspect for unauthorized webshells or anomalous w3wp.exe child "
                    "processes, and rotate ASP.NET machine keys."
                ),
                "evidence": evidence,
            }

        status, baseline, reason = evaluate_nemesiis_compliance(
            parsed, patch_date_override=str(patch_date_opt) if patch_date_opt else None
        )
        ver_display = str(parsed.get("version_str", "unknown"))

        if status == "Vulnerable":
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_version": ver_display,
                "fixed_version": baseline,
                "finding": reason,
                "remediation": (
                    "Apply Microsoft December 2026 .NET Framework security updates immediately, "
                    "perform a full reboot so updated System.Web binaries load, audit for webshells "
                    "and persistence mechanisms, and rotate ASP.NET machine keys."
                ),
                "evidence": evidence,
            }

        if status == "OK":
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "OK",
                "cve": TARGET_CVE,
                "severity": "NONE",
                "detected_version": ver_display,
                "fixed_version": baseline,
                "finding": reason,
                "remediation": "No action required.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "Inconclusive",
            "cve": TARGET_CVE,
            "severity": "HIGH",
            "detected_version": ver_display,
            "fixed_version": baseline,
            "finding": reason,
            "remediation": (
                "Confirm Microsoft December 2026 .NET Framework security updates (>= 2026-12-08) "
                "and reboot status on the IIS server, and rotate ASP.NET machine keys if exposed "
                "prior to patching."
            ),
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Microsoft .NET Framework / IIS NemesIIS Compliance Audit (CVE-2026-142748)"
    )
    parser.add_argument("--target", required=True, help="Target IIS URL, hostname/IP, or local inventory directory")
    parser.add_argument("--version", dest="netfx_version", help="Override .NET version (e.g. '.NET Framework 4.8.1')")
    parser.add_argument("--patch-date", dest="patch_date", help="Optional last .NET Framework patch date (YYYY-MM-DD)")
    parser.add_argument("--port", type=int, help="Optional HTTP/HTTPS port")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with inventory/web.config")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.netfx_version:
        opts["netfx_version"] = args.netfx_version
    if args.patch_date:
        opts["patch_date"] = args.patch_date
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(MicrosoftNemesIisAuditPlugin(args.target, opts).run_audit())
