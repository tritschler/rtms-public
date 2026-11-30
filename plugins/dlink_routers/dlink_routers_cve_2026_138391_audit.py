#!/usr/bin/env python3
"""
RTMS Audit Plugin — D-Link Multi-Model Routers (DI-8100, R18, R95, DSL-2640B, DIR-X1860Z) Firmware Compliance Audit
Target CVEs (14 Critical CVEs):
  - D-Link DI-8100 (<= 16.07.26A1):
    * CVE-2026-138391 (CVSS 10.0): Heap-based buffer overflow in jhttpd.
  - D-Link R18 / R18 A1 (<= 1.20.B01):
    * CVE-2026-138366, CVE-2026-138365, CVE-2026-138362, CVE-2026-138361 (CVSS 9.3):
      Stack-based buffer overflows in httpd / DHMAPI handlers.
  - D-Link R95 (<= 1.04B04Beta):
    * CVE-2026-138355, CVE-2026-138227, CVE-2026-138226, CVE-2026-138225 (CVSS 9.3):
      OS command injections in DHMAPI SOAP handlers.
  - D-Link DSL-2640B (<= 3.0.6.0.41):
    * CVE-2026-138290, CVE-2026-138288, CVE-2026-138287 (CVSS 9.3):
      OS command injections in IP Filter, WAN, and Port Mapping CGI endpoints.
  - D-Link DIR-X1860Z (<= 1.0.7.260821.161908):
    * CVE-2026-138279, CVE-2026-138278 (CVSS 9.3):
      OS command injection and stack-based buffer overflow in routerd / CGI handlers.

Strictly read-only passive firmware version check via device status page or supplied firmware string.
"""

import argparse
import re
import ssl
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str, options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


DLINK_MODEL_SPECS: Dict[str, Dict] = {
    "DI-8100": {
        "max_vuln": (16, 7, 26),
        "fixed": "16.07.27+",
        "cvss": 10.0,
        "cves": ["CVE-2026-138391"],
    },
    "R18": {
        "max_vuln": (1, 20, 1),
        "fixed": "1.21+",
        "cvss": 9.3,
        "cves": ["CVE-2026-138366", "CVE-2026-138365", "CVE-2026-138362", "CVE-2026-138361"],
    },
    "R95": {
        "max_vuln": (1, 4, 4),
        "fixed": "1.05+",
        "cvss": 9.3,
        "cves": ["CVE-2026-138355", "CVE-2026-138227", "CVE-2026-138226", "CVE-2026-138225"],
    },
    "DSL-2640B": {
        "max_vuln": (3, 0, 6, 0, 41),
        "fixed": "3.0.6.0.42+",
        "cvss": 9.3,
        "cves": ["CVE-2026-138290", "CVE-2026-138288", "CVE-2026-138287"],
    },
    "DIR-X1860Z": {
        "max_vuln": (1, 0, 7, 260821),
        "fixed": "1.0.8+",
        "cvss": 9.3,
        "cves": ["CVE-2026-138279", "CVE-2026-138278"],
    },
}

ALL_DLINK_CVES: List[str] = [
    cve for spec in DLINK_MODEL_SPECS.values() for cve in spec["cves"]
]


def parse_dlink_router_firmware(
    text: str, explicit_model: Optional[str] = None
) -> Optional[Tuple[str, Tuple[int, ...]]]:
    """
    Parse a D-Link model and firmware version string into (normalized_model, version_tuple).
    Examples:
      - 'DI-8100 16.07.26A1' or '16.07.26A1' -> ('DI-8100', (16, 7, 26))
      - 'R18 1.20.B01' or '1.20.B01' -> ('R18', (1, 20, 1))
      - 'R95 1.04B04Beta' or '1.04B04Beta' -> ('R95', (1, 4, 4))
      - 'DSL-2640B 3.0.6.0.41' or '3.0.6.0.41' -> ('DSL-2640B', (3, 0, 6, 0, 41))
      - 'DIR-X1860Z 1.0.7.260821.161908' -> ('DIR-X1860Z', (1, 0, 7, 260821))
    """
    if not text:
        return None

    upper = text.upper()
    detected_model = (explicit_model or "").strip().upper() or None
    if detected_model and detected_model not in DLINK_MODEL_SPECS:
        return None

    if not detected_model:
        for candidate in ("DIR-X1860Z", "DSL-2640B", "DI-8100", "R18", "R95"):
            if candidate in upper:
                detected_model = candidate
                break

    # Extract version numbers after stripping known model names (which contain digits like 8100, 18, 95, 2640, 1860)
    cleaned = re.sub(r"\b(?:DIR-X1860Z|DSL-2640B|DI-8100|R18(?:\s+A1)?|R95)\b", " ", text, flags=re.IGNORECASE)

    # Match multi-segment version strings like 3.0.6.0.41, 1.0.7.260821.161908, 16.07.26A1, 1.20.B01, 1.04B04Beta
    m_long = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?\b", cleaned, re.IGNORECASE)
    if m_long:
        nums = [int(g) for g in m_long.groups() if g is not None]
        if not detected_model:
            if nums[0] == 3 and len(nums) >= 5:
                detected_model = "DSL-2640B"
            elif nums[:3] == [1, 0, 7] or nums[:2] == [1, 0]:
                detected_model = "DIR-X1860Z"
        if detected_model == "DIR-X1860Z":
            return detected_model, tuple(nums[:4])
        if detected_model == "DSL-2640B":
            return detected_model, tuple((nums + [0] * 5)[:5])

    m_short = re.search(
        r"\bv?(\d+)\.(\d+)(?:(?:\.|B|\.B)(\d+))?(?:[A-Za-z0-9]*)?\b",
        cleaned,
        re.IGNORECASE,
    )
    if not m_short:
        return None

    v_tuple = (int(m_short.group(1)), int(m_short.group(2)), int(m_short.group(3) or 0))
    if not detected_model:
        if v_tuple[0] == 16:
            detected_model = "DI-8100"
        elif "BETA" in upper or v_tuple[1] in (4, 5):
            detected_model = "R95"
        elif v_tuple[0] == 1 and v_tuple[1] >= 20:
            detected_model = "R18"
        else:
            detected_model = "DI-8100"

    if detected_model == "DSL-2640B" and len(v_tuple) < 5:
        v_tuple = (v_tuple[0], v_tuple[1], v_tuple[2], 0, 0)
    elif detected_model == "DIR-X1860Z" and len(v_tuple) < 4:
        v_tuple = (v_tuple[0], v_tuple[1], v_tuple[2], 0)

    return detected_model, v_tuple


def is_dlink_router_vulnerable(
    model: str, version: Tuple[int, ...]
) -> Tuple[bool, str, List[str], float]:
    """Return (is_vulnerable, fixed_version, cves, cvss) for the given D-Link router model and firmware tuple."""
    norm_model = model.strip().upper()
    spec = DLINK_MODEL_SPECS.get(norm_model)
    if not spec:
        return False, "Unknown", [], 0.0
    max_vuln = spec["max_vuln"]
    is_vuln = version <= max_vuln
    return is_vuln, spec["fixed"], list(spec["cves"]), float(spec["cvss"])


class DLinkRoutersAuditPlugin(BasePlugin):
    name = "dlink_routers_cve_2026_138391_audit"
    description = (
        "Passive firmware version check for D-Link DI-8100, R18, R95, DSL-2640B, and DIR-X1860Z routers "
        "(CVE-2026-138391 and 13 additional Critical CVEs, CVSS up to 10.0)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "dlink_routers_cve_2026_138391_audit",
            "description": (
                "Passive firmware version check for D-Link DI-8100, R18, R95, DSL-2640B, and DIR-X1860Z routers "
                "(CVE-2026-138391 and 13 additional Critical CVEs, CVSS up to 10.0)"
            ),
            "severity": "CRITICAL",
            "cve": ", ".join(ALL_DLINK_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 80))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", False) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = f"{base_url}/"
        req = urllib.request.Request(url, headers={"User-Agent": "RTMS-Compliance-Audit/1.0"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                body = resp.read(65536).decode("utf-8", errors="ignore")
                if any(k in body.upper() for k in ("D-LINK", "DI-8100", "R18", "R95", "DSL-2640B", "DIR-X1860Z")):
                    parsed = parse_dlink_router_firmware(body, self.options.get("model"))
                    if parsed:
                        model_name, ver_tuple = parsed
                        ver_str = f"{model_name} {'.'.join(str(x) for x in ver_tuple)}"
                        evidence.append(f"Firmware extracted from /: {ver_str}")
                        return ver_str, evidence
        except Exception as e:
            evidence.append(f"HTTP probe {url} failed: {e}")
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("firmware_version")
        explicit_model = self.options.get("model")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied firmware_version option: {raw_version}")
        else:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_DLINK_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine D-Link router model and firmware version.",
                "remediation": "Upgrade D-Link router firmware to the latest vendor release and restrict management UI access.",
                "evidence": evidence,
            }

        parsed = parse_dlink_router_firmware(str(raw_version), explicit_model)
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_DLINK_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized D-Link router model or firmware version format: '{raw_version}'.",
                "remediation": "Upgrade D-Link router firmware to the latest vendor release and restrict management UI access.",
                "evidence": evidence,
            }

        model_name, ver_tuple = parsed
        vuln, fixed, model_cves, cvss_score = is_dlink_router_vulnerable(model_name, ver_tuple)
        ver_display = ".".join(str(x) for x in ver_tuple)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": model_cves,
                "severity": "CRITICAL",
                "cvss": cvss_score,
                "detected_model": model_name,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"D-Link {model_name} firmware {ver_display} is vulnerable to "
                    f"{', '.join(model_cves)}."
                ),
                "remediation": (
                    f"Upgrade D-Link {model_name} firmware to {fixed} and restrict web/SOAP management exposure immediately."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": model_cves,
            "severity": "NONE",
            "detected_model": model_name,
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"D-Link {model_name} firmware {ver_display} is above the affected firmware build.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="D-Link Multi-Model Routers (DI-8100, R18, R95, DSL-2640B, DIR-X1860Z) Passive Firmware Audit"
    )
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--model", help="Optional D-Link model (DI-8100, R18, R95, DSL-2640B, DIR-X1860Z)")
    parser.add_argument("--version", dest="firmware_version", help="Override detected firmware version string")
    args = parser.parse_args()
    opts: Dict = {}
    if args.firmware_version:
        opts["firmware_version"] = args.firmware_version
    if args.model:
        opts["model"] = args.model
    print(DLinkRoutersAuditPlugin(args.target, opts).run_audit())
