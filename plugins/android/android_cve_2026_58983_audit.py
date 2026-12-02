#!/usr/bin/env python3
"""
RTMS Audit Plugin — Android 17 QPR2 Multi-CVE Security Patch Level Compliance Audit
Target CVEs (December 2026 Android Security Bulletin — 8 Critical CVEs, CVSS v3.1: 9.8):
  - CVE-2026-58983 (CVSS 9.8): Permission bypass in isEapOnlySafeMethod (EapSessionConfig.java).
  - CVE-2026-58982 (CVSS 9.8): Permission bypass in isEapOnlySafeMethod (EapSessionConfig.java).
  - CVE-2026-58897 (CVSS 9.8): Permission bypass in multiple framework locations.
  - CVE-2026-58896 (CVSS 9.8): Permission bypass in multiprecision_fast_mod_P256 (p_256_multprecision.cc).
  - CVE-2026-58888 (CVSS 9.8): Use-after-free in wpa_bss_update (bss.c).
  - CVE-2026-58831 (CVSS 9.8): Use-after-free in multiple locations.
  - CVE-2026-49929 (CVSS 9.8): Out-of-bounds write in hostapd_process_ml_assoc_req (ieee802_11_eht.c).
  - CVE-2026-59024 (CVSS 9.8): Out-of-bounds write in impeg2d_dec_i_mb_params (impeg2d_i_pic.c).

Affected Releases & Patch Compliance Baseline:
  - Android 17-qpr2 (and Android 17 builds with security patch level < 2026-12-05)
  - Patched Baseline: Security Patch Level >= 2026-12-05 (or Android 17-qpr3+ / Android 18+)

Strictly read-only passive compliance check via MDM/inventory version or security patch
level string, or read-only inspection of /system/build.prop on local Android hosts.
"""

import argparse
import os
import re
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


ANDROID_CVES: List[str] = [
    "CVE-2026-58983",
    "CVE-2026-58982",
    "CVE-2026-58897",
    "CVE-2026-58896",
    "CVE-2026-58888",
    "CVE-2026-58831",
    "CVE-2026-49929",
    "CVE-2026-59024",
]

MIN_PATCH_LEVEL: Tuple[int, int, int] = (2026, 12, 5)
MIN_PATCH_LEVEL_STR = "2026-12-05"


def parse_android_security_patch(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Android security patch level date (YYYY-MM-DD) from an inventory string
    or build.prop line (e.g. '2026-11-05', 'ro.build.version.security_patch=2026-12-05').
    """
    if not text:
        return None
    m = re.search(r"\b(20\d{2})[.\-](\d{2})[.\-](\d{2})\b", text.strip())
    if not m:
        return None
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    return (year, month, day)


def parse_android_release(text: str) -> Optional[Tuple[int, Optional[int]]]:
    """
    Parse an Android release identifier into (major_version, qpr_number_or_None).
    Examples:
      - '17-qpr2' -> (17, 2)
      - 'Android 17 QPR2' -> (17, 2)
      - '17-qpr3' -> (17, 3)
      - 'Android 18' -> (18, None)
      - '17' -> (17, None)
    """
    if not text:
        return None
    cleaned = text.strip()
    m_qpr = re.search(r"\b(?:android[\s/\-]*)?(\d{1,2})(?:\.\d+)?[\s\-_]*qpr[\s\-_]*(\d+)\b", cleaned, re.IGNORECASE)
    if m_qpr:
        return (int(m_qpr.group(1)), int(m_qpr.group(2)))

    m_rel = re.search(r"\bandroid[\s/\-]+(\d{1,2})(?:\.\d+)?\b", cleaned, re.IGNORECASE)
    if m_rel:
        return (int(m_rel.group(1)), None)

    m_bare = re.match(r"^\s*(\d{1,2})(?:\.\d+)?\s*$", cleaned)
    if m_bare:
        return (int(m_bare.group(1)), None)

    return None


def is_android_vulnerable(
    release: Optional[Tuple[int, Optional[int]]] = None,
    patch_level: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate Android release and/or security patch level against the Dec 2026 8-CVE batch:
      - If a security patch level is provided:
          * < 2026-12-05 -> Vulnerable (fixed in 2026-12-05)
          * >= 2026-12-05 -> OK
      - Otherwise, if a release is provided:
          * Android 17-qpr2 (or Android 17 with qpr <= 2 / unspecified) -> Vulnerable
          * Android 17-qpr3+ or Android >= 18 -> OK
          * Android < 17 -> Outside 17-qpr2 CPE scope (recommend verifying patch level >= 2026-12-05)
    Returns (is_vulnerable, fixed_baseline, reason).
    """
    if patch_level is not None:
        spl_str = f"{patch_level[0]:04d}-{patch_level[1]:02d}-{patch_level[2]:02d}"
        if patch_level < MIN_PATCH_LEVEL:
            return (
                True,
                MIN_PATCH_LEVEL_STR,
                f"Android security patch level {spl_str} predates {MIN_PATCH_LEVEL_STR}.",
            )
        return (
            False,
            MIN_PATCH_LEVEL_STR,
            f"Android security patch level {spl_str} meets or exceeds {MIN_PATCH_LEVEL_STR}.",
        )

    if release is not None:
        major, qpr = release
        if major == 17 and (qpr is None or qpr <= 2):
            label = f"Android {major}-qpr{qpr}" if qpr is not None else f"Android {major}"
            return (
                True,
                f"17-qpr3 / patch level {MIN_PATCH_LEVEL_STR}",
                f"{label} matches affected Android 17-qpr2 advisory scope without confirmed {MIN_PATCH_LEVEL_STR} patch level.",
            )
        if major > 17 or (major == 17 and qpr is not None and qpr >= 3):
            label = f"Android {major}-qpr{qpr}" if qpr is not None else f"Android {major}"
            return (
                False,
                f"17-qpr3 / patch level {MIN_PATCH_LEVEL_STR}",
                f"{label} is at or above patched release baseline.",
            )
        return (
            False,
            MIN_PATCH_LEVEL_STR,
            f"Android {major} is outside the Android 17-qpr2 release scope (verify security patch level >= {MIN_PATCH_LEVEL_STR}).",
        )

    return (False, MIN_PATCH_LEVEL_STR, "No Android release or security patch level supplied.")


class AndroidAuditPlugin(BasePlugin):
    name = "android_cve_2026_58983_audit"
    description = (
        "Passive release and security patch level compliance check for 8 Android 17-qpr2 critical CVEs "
        "(CVE-2026-58983, CVE-2026-58982, CVE-2026-58897, CVE-2026-58896, CVE-2026-58888, CVE-2026-58831, "
        "CVE-2026-49929, CVE-2026-59024 — CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "android_cve_2026_58983_audit",
            "description": (
                "Passive release and security patch level compliance check for 8 Android 17-qpr2 critical CVEs "
                "(CVE-2026-58983..CVE-2026-59024, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": ", ".join(ANDROID_CVES),
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _read_local_build_prop(self) -> Tuple[Optional[str], Optional[str], List[str]]:
        evidence: List[str] = []
        build_prop = "/system/build.prop"
        if not os.path.isfile(build_prop):
            return None, None, evidence
        rel_val: Optional[str] = None
        spl_val: Optional[str] = None
        try:
            with open(build_prop, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if s.startswith("ro.build.version.release="):
                        rel_val = s.split("=", 1)[1].strip()
                    elif s.startswith("ro.build.version.security_patch="):
                        spl_val = s.split("=", 1)[1].strip()
            if rel_val or spl_val:
                evidence.append(f"Read-only /system/build.prop metadata: release={rel_val}, security_patch={spl_val}")
        except Exception as e:
            evidence.append(f"Unable to read {build_prop}: {e}")
        return rel_val, spl_val, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        raw_version = self.options.get("android_version") or self.options.get("version") or ""
        raw_patch = self.options.get("patch_level") or self.options.get("security_patch") or ""
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied android_version option: {raw_version}")
        if raw_patch:
            evidence.append(f"Using supplied patch_level option: {raw_patch}")

        if not raw_version and not raw_patch and self.target.strip().lower() in ("localhost", "127.0.0.1", "::1"):
            local_rel, local_spl, local_ev = self._read_local_build_prop()
            evidence.extend(local_ev)
            raw_version = local_rel or ""
            raw_patch = local_spl or ""

        combined = f"{raw_version} {raw_patch}".strip()
        if not combined:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ANDROID_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Android release or security patch level "
                    "(supply --version such as '17-qpr2' or '2026-11-05' from MDM/device inventory)."
                ),
                "remediation": f"Apply Android Security Patch Level {MIN_PATCH_LEVEL_STR} or later.",
                "evidence": evidence,
            }

        parsed_patch = parse_android_security_patch(raw_patch or combined)
        parsed_release = parse_android_release(raw_version or combined)

        if parsed_patch is None and parsed_release is None:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ANDROID_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Android release or patch level format: '{combined}'.",
                "remediation": f"Apply Android Security Patch Level {MIN_PATCH_LEVEL_STR} or later.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_android_vulnerable(release=parsed_release, patch_level=parsed_patch)
        ver_display = combined

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(ANDROID_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": f"Android device ({ver_display}) is vulnerable to 8 critical CVEs ({', '.join(ANDROID_CVES)}): {reason}",
                "remediation": f"Update affected Android devices to security patch level {MIN_PATCH_LEVEL_STR} or later (Android 17-qpr3+).",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ANDROID_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": f"Android device ({ver_display}) is compliant: {reason}",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Android 17-qpr2 8-CVE Passive Security Patch Compliance Audit")
    parser.add_argument("--target", required=True, help="Target device identifier, MDM asset ID, or localhost")
    parser.add_argument(
        "--version",
        dest="android_version",
        help="Android release or security patch level (e.g. '17-qpr2', '2026-11-05', '17-qpr2 / 2026-12-05')",
    )
    parser.add_argument("--patch-level", dest="patch_level", help="Explicit Android security patch date (YYYY-MM-DD)")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.android_version:
        opts["android_version"] = args.android_version
    if args.patch_level:
        opts["patch_level"] = args.patch_level
    print(AndroidAuditPlugin(args.target, opts).run_audit())
