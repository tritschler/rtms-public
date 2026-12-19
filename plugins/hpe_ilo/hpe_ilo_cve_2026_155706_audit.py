#!/usr/bin/env python3
"""
RTMS Audit Plugin — HPE Integrated Lights-Out (iLO 5 / iLO 6 / iLO 7) IPMI-over-LAN Audit
Target CVE:
  - CVE-2026-155706 (CVSS v4.0: 9.2, Critical): Authentication-related information exposure
    in HPE Integrated Lights-Out 5, 6, and 7 IPMI-over-LAN under certain conditions.

Affected & Patched Firmware Versions:
  - HPE iLO 5: 1.35 through 3.22 (Fixed in 3.23+)
  - HPE iLO 6: 1.10 through 1.79 (Fixed in 1.80+)
  - HPE iLO 7: 1.19.00 through 1.25.02 (Fixed in 1.27+)

Strictly read-only passive version compliance check via supplied firmware version (`--version`),
local hardware inventory/Redfish export inspection (`--project-dir`), or non-intrusive
unauthenticated HTTP/HTTPS `GET` inspection of Redfish (`/redfish/v1/`) and legacy XML
metadata (`/xmldata?item=All`) endpoints.
Does NOT send IPMI-over-LAN packets, brute-force credentials, or alter BMC settings.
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


TARGET_CVE = "CVE-2026-155706"
CVSS_SCORE = 9.2

ILO_POLICY: Dict[str, Dict[str, Tuple[int, int, int]]] = {
    "ilo5": {"min_affected": (1, 35, 0), "fixed": (3, 23, 0)},
    "ilo6": {"min_affected": (1, 10, 0), "fixed": (1, 80, 0)},
    "ilo7": {"min_affected": (1, 19, 0), "fixed": (1, 27, 0)},
}

ILO_FIXED_STR: Dict[str, str] = {
    "ilo5": "3.23",
    "ilo6": "1.80",
    "ilo7": "1.27",
}

ILO_LABEL: Dict[str, str] = {
    "ilo5": "HPE iLO 5",
    "ilo6": "HPE iLO 6",
    "ilo7": "HPE iLO 7",
}


def _normalize_generation(gen: Optional[str]) -> str:
    if not gen:
        return ""
    clean = gen.strip().lower().replace(" ", "").replace("-", "").replace("_", "")
    if clean in ("5", "ilo5", "hpeilo5", "integratedlightsout5"):
        return "ilo5"
    if clean in ("6", "ilo6", "hpeilo6", "integratedlightsout6"):
        return "ilo6"
    if clean in ("7", "ilo7", "hpeilo7", "integratedlightsout7"):
        return "ilo7"
    return ""


def _parse_ver_tuple(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", ver_str.strip(), re.IGNORECASE)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_ilo_version(
    text: str, generation_hint: str = ""
) -> Optional[Tuple[str, int, int, int]]:
    """
    Parse an HPE iLO generation and firmware version into (gen, major, minor, patch)
    where gen is 'ilo5', 'ilo6', 'ilo7', or '' if ambiguous.
    Examples:
      - 'iLO 5 3.22' -> ('ilo5', 3, 22, 0)
      - 'HPE iLO 6 v1.79' -> ('ilo6', 1, 79, 0)
      - 'Integrated Lights-Out 7 1.25.02' -> ('ilo7', 1, 25, 2)
      - '3.22' -> ('ilo5', 3, 22, 0)
    """
    if not text:
        return None

    clean = text.strip()
    norm_hint = _normalize_generation(generation_hint)

    # Explicit generation + version in text (e.g., "iLO 6 1.79", "Integrated Lights-Out 7 1.25.02")
    m_labeled = re.search(
        r"(?:Integrated\s+Lights-Out|iLO)\s*([567])[^0-9\r\n]{0,30}v?(\d+\.\d+(?:\.\d+)?)",
        clean,
        re.IGNORECASE,
    )
    if m_labeled:
        gen = f"ilo{m_labeled.group(1)}"
        vt = _parse_ver_tuple(m_labeled.group(2))
        if vt:
            return (gen, vt[0], vt[1], vt[2])

    # XML <PN> / <FWRI> pair (from /xmldata?item=All)
    m_pn = re.search(r"<PN>([^<]*(?:iLO\s*[567]|Lights-Out\s*[567])[^<]*)</PN>", clean, re.IGNORECASE)
    m_fwri = re.search(r"<FWRI>\s*v?(\d+\.\d+(?:\.\d+)?)\s*</FWRI>", clean, re.IGNORECASE)
    if m_pn and m_fwri:
        g_match = re.search(r"([567])", m_pn.group(1))
        vt = _parse_ver_tuple(m_fwri.group(1))
        if g_match and vt:
            return (f"ilo{g_match.group(1)}", vt[0], vt[1], vt[2])

    # JSON Redfish / inventory snippet
    try:
        data = json.loads(clean)
        if isinstance(data, dict):
            parsed_json = _extract_from_redfish_dict(data, norm_hint)
            if parsed_json:
                return parsed_json
    except Exception:
        pass

    # Standalone version string (e.g. "3.22", "1.25.02", "1.80")
    m_raw = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-._+][0-9a-zA-Z.-]+)?\s*$", clean)
    if m_raw:
        major, minor, patch = int(m_raw.group(1)), int(m_raw.group(2)), int(m_raw.group(3) or 0)
        if norm_hint:
            return (norm_hint, major, minor, patch)
        if major == 3:
            return ("ilo5", major, minor, patch)
        return ("", major, minor, patch)

    return None


def _extract_from_redfish_dict(
    data: Dict, generation_hint: str = ""
) -> Optional[Tuple[str, int, int, int]]:
    """Extract (gen, major, minor, patch) from a Redfish / inventory JSON dict."""
    norm_hint = _normalize_generation(generation_hint)
    gen_detected = norm_hint
    ver_str = ""

    # Check HPE OEM Manager block in /redfish/v1/
    oem = data.get("Oem")
    if isinstance(oem, dict):
        hpe = oem.get("Hpe") or oem.get("Hp")
        if isinstance(hpe, dict):
            mgrs = hpe.get("Manager")
            if isinstance(mgrs, list) and mgrs:
                mgr = mgrs[0] if isinstance(mgrs[0], dict) else {}
                mgr_type = str(mgr.get("ManagerType", ""))
                g_m = re.search(r"iLO\s*([567])", mgr_type, re.IGNORECASE)
                if g_m:
                    gen_detected = f"ilo{g_m.group(1)}"
                ver_str = str(
                    mgr.get("ManagerFirmwareVersion")
                    or mgr.get("FirmwareVersion")
                    or ""
                ).strip()
            if not ver_str:
                ver_str = str(hpe.get("ManagerFirmwareVersion") or "").strip()

    # Generic / inventory keys
    if not gen_detected:
        for k in ("generation", "model", "product", "ManagerType", "Name"):
            val = str(data.get(k, ""))
            g_m = re.search(r"(?:iLO|Lights-Out)\s*([567])", val, re.IGNORECASE)
            if g_m:
                gen_detected = f"ilo{g_m.group(1)}"
                break

    if not ver_str:
        for k in ("FirmwareVersion", "firmware_version", "version", "RedfishVersion"):
            if k == "RedfishVersion":
                continue
            val = str(data.get(k, "")).strip()
            if val:
                ver_str = val
                break

    if ver_str:
        vt = _parse_ver_tuple(ver_str)
        if vt:
            if not gen_detected and vt[0] == 3:
                gen_detected = "ilo5"
            return (gen_detected, vt[0], vt[1], vt[2])

    return None


def evaluate_ilo_version(
    gen: str, major: int, minor: int, patch: int
) -> Tuple[Optional[bool], str, str]:
    """
    Evaluate an HPE iLO generation & firmware version against CVE-2026-155706.
    Returns (is_vulnerable_or_None_if_ambiguous, fixed_version, reason).
    """
    ver = (major, minor, patch)
    disp = f"{major}.{minor:02d}.{patch:02d}" if (gen == "ilo7" and patch > 0) else f"{major}.{minor}"
    if patch > 0 and gen != "ilo7":
        disp = f"{major}.{minor}.{patch}"

    norm_gen = _normalize_generation(gen)
    if norm_gen not in ILO_POLICY:
        return (
            None,
            "iLO 5: 3.23 / iLO 6: 1.80 / iLO 7: 1.27",
            (
                f"Firmware version {disp} detected without unambiguous iLO generation (5, 6, or 7). "
                "Specify `--generation 5|6|7` (Note: iLO 6 1.10–1.79 and iLO 7 1.19.00–1.25.02 overlap in 1.x numbering)."
            ),
        )

    policy = ILO_POLICY[norm_gen]
    fixed_str = ILO_FIXED_STR[norm_gen]
    label = ILO_LABEL[norm_gen]

    if policy["min_affected"] <= ver < policy["fixed"]:
        return (
            True,
            fixed_str,
            f"{label} firmware {disp} (< {fixed_str}) is vulnerable to {TARGET_CVE} (CVSS v4.0: {CVSS_SCORE}).",
        )

    if ver >= policy["fixed"]:
        return (
            False,
            fixed_str,
            f"{label} firmware {disp} is patched (>= {fixed_str}) against {TARGET_CVE}.",
        )

    return (
        False,
        fixed_str,
        f"{label} firmware {disp} is below the listed NVD/HPE affected range; upgrading to {fixed_str}+ is recommended.",
    )


class HpeIloAuditPlugin(BasePlugin):
    name = "hpe_ilo_cve_2026_155706_audit"
    description = (
        "Passive firmware compliance check for HPE Integrated Lights-Out (iLO 5/6/7) "
        "IPMI-over-LAN vulnerability (CVE-2026-155706, CVSS 9.2)"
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
            return bool(ports & {80, 443, 623, 8443, 17988}) or not ports
        if isinstance(target_services, dict):
            for k, v in target_services.items():
                try:
                    if int(k) in (80, 443, 623, 8443, 17988):
                        return True
                except (ValueError, TypeError):
                    pass
                s = str(v).lower()
                if any(tok in s for tok in ("ilo", "redfish", "ipmi", "bmc", "hpe", "https")):
                    return True
            return False
        return True

    def _scan_local_dir(
        self, base_dir: str, gen_hint: str
    ) -> Tuple[Optional[Tuple[str, int, int, int]], List[str], Dict[str, str]]:
        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        found_parsed: Optional[Tuple[str, int, int, int]] = None
        if not base_dir or not os.path.isdir(base_dir):
            return None, evidence, indicators

        candidate_files = (
            "redfish.json",
            "ilo_inventory.json",
            "bmc.json",
            "xmldata.xml",
            "inventory.yml",
            "inventory.yaml",
            "docker-compose.yml",
            "Dockerfile",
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

            if re.search(r"ipmi[_-]?over[_-]?lan\s*[:=]\s*(?:true|1|enabled)", content, re.IGNORECASE):
                indicators["ipmi_over_lan"] = "enabled"
                evidence.append(f"Config indicator in {fname}: IPMI-over-LAN enabled")

            if found_parsed is None:
                parsed = parse_ilo_version(content, generation_hint=gen_hint)
                if parsed:
                    found_parsed = parsed
                    evidence.append(
                        f"HPE iLO version extracted from {fname}: {parsed[0] or 'unknown'} {parsed[1]}.{parsed[2]}.{parsed[3]}"
                    )

        return found_parsed, evidence, indicators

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

    def _probe_http_endpoints(
        self, target: str, timeout: int, port: Optional[int], use_https: Optional[bool], gen_hint: str
    ) -> Tuple[Optional[Tuple[str, int, int, int]], bool, bool, List[str]]:
        evidence: List[str] = []
        service_responsive = False
        ilo_detected = False

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for base in self._build_base_urls(target, port, use_https):
            for path in ("/redfish/v1/", "/xmldata?item=All", "/"):
                url = f"{base}{path}"
                req = urllib.request.Request(
                    url,
                    method="GET",
                    headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "application/json, text/xml, */*"},
                )
                body = ""
                headers: Dict[str, str] = {}
                try:
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                        service_responsive = True
                        headers = {k.lower(): v for k, v in resp.headers.items()}
                        body = resp.read(65536).decode("utf-8", errors="ignore")
                except urllib.error.HTTPError as e:
                    service_responsive = True
                    headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(16384).decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                except Exception as e:
                    evidence.append(f"Passive GET {url} failed: {e}")
                    break

                server_hdr = headers.get("server", "")
                if server_hdr:
                    evidence.append(f"{url} Server: {server_hdr}")
                combined = f"{server_hdr} {body[:2000]}".lower()
                if any(tok in combined for tok in ("ilo", "lights-out", "hpe", "hewlett packard enterprise")):
                    ilo_detected = True

                for candidate_text in (body, server_hdr):
                    parsed = parse_ilo_version(candidate_text, generation_hint=gen_hint)
                    if parsed:
                        evidence.append(f"Extracted HPE iLO metadata from {url}")
                        return parsed, True, True, evidence

        return None, service_responsive, ilo_detected, evidence

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 6))
        port = int(self.options["port"]) if self.options.get("port") is not None else None
        use_https = self.options.get("https")
        gen_hint = str(self.options.get("generation") or self.options.get("ilo_generation") or "")
        raw_version = self.options.get("ilo_version") or self.options.get("version")
        project_dir = self.options.get("project_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )

        evidence: List[str] = []
        indicators: Dict[str, str] = {}
        service_responsive = False
        ilo_detected = False
        parsed: Optional[Tuple[str, int, int, int]] = None

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
            parsed = parse_ilo_version(str(raw_version), generation_hint=gen_hint)
        elif project_dir:
            parsed, scan_ev, indicators = self._scan_local_dir(str(project_dir), gen_hint)
            evidence.extend(scan_ev)
        else:
            parsed, service_responsive, ilo_detected, probe_ev = self._probe_http_endpoints(
                self.target, timeout, port, use_https, gen_hint
            )
            evidence.extend(probe_ev)

        if not parsed:
            if ilo_detected:
                finding = (
                    "HPE iLO management interface detected, but exact firmware version was not exposed passively. "
                    "Verify via authenticated Redfish/iLO web UI or supply `--version` and `--generation`."
                )
            elif service_responsive:
                finding = "HTTP/HTTPS endpoint responsive, but no HPE iLO firmware metadata observed."
            else:
                finding = "Could not passively determine HPE iLO generation or firmware version."

            res: Dict[str, object] = {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM" if ilo_detected else "INFO",
                "service_responsive": service_responsive,
                "finding": finding,
                "remediation": (
                    "Verify HPE iLO firmware version and upgrade to iLO 5 >= 3.23, iLO 6 >= 1.80, "
                    "or iLO 7 >= 1.27; disable IPMI-over-LAN if unused and restrict BMC network access."
                ),
                "evidence": evidence,
            }
            if indicators:
                res["config_indicators"] = indicators
            return res

        gen, major, minor, patch = parsed
        vuln, fixed, reason = evaluate_ilo_version(gen, major, minor, patch)
        ver_display = f"{major}.{minor:02d}.{patch:02d}" if (gen == "ilo7" and patch > 0) else (
            f"{major}.{minor}.{patch}" if patch > 0 else f"{major}.{minor}"
        )

        if vuln is None:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": TARGET_CVE,
                "severity": "MEDIUM",
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": "Re-run with `--generation 5|6|7` to confirm compliance against HPE iLO advisories.",
                "evidence": evidence,
            }

        if vuln:
            res = {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": TARGET_CVE,
                "severity": "CRITICAL",
                "cvss": CVSS_SCORE,
                "detected_generation": ILO_LABEL.get(gen, gen),
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade {ILO_LABEL.get(gen, 'HPE iLO')} firmware immediately to version {fixed} or later. "
                    "As an interim mitigation, disable IPMI-over-LAN if not required and restrict BMC access to trusted management networks."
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
            "cve": TARGET_CVE,
            "severity": "NONE",
            "detected_generation": ILO_LABEL.get(gen, gen),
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
        description="HPE Integrated Lights-Out (iLO 5/6/7) IPMI-over-LAN Compliance Audit (CVE-2026-155706)"
    )
    parser.add_argument("--target", required=True, help="Target BMC URL, hostname/IP, or local inventory directory")
    parser.add_argument("--version", dest="ilo_version", help="Override detected iLO firmware version (e.g. 1.79)")
    parser.add_argument("--generation", choices=["5", "6", "7"], help="HPE iLO generation (5, 6, or 7)")
    parser.add_argument("--port", type=int, help="Optional target HTTP/HTTPS port")
    parser.add_argument("--project-dir", dest="project_dir", help="Optional local directory with Redfish/XML/inventory exports")
    args = parser.parse_args()
    opts: Dict[str, object] = {}
    if args.ilo_version:
        opts["ilo_version"] = args.ilo_version
    if args.generation:
        opts["generation"] = args.generation
    if args.port is not None:
        opts["port"] = args.port
    if args.project_dir:
        opts["project_dir"] = args.project_dir
    print(HpeIloAuditPlugin(args.target, opts).run_audit())
