#!/usr/bin/env python3
"""
RTMS Audit Plugin — Keycloak / Red Hat Build of Keycloak IdP Broker Auth Bypass Audit
Target CVE:
  - CVE-2026-127227 (CVSS v3.1: 9.6, Critical): Improper session user tracking during
    identity provider (IdP) brokering login flows in Keycloak / Red Hat Build of Keycloak
    and Red Hat Single Sign-On, allowing authentication bypass when IdP brokering is used.

Affected & Patched Scope (Red Hat / NVD Advisory):
  - Red Hat Build of Keycloak 26.4 (and unpatched Keycloak < 26.5.0 prior to vendor errata)
  - Red Hat Single Sign-On (RH-SSO) 7.x / 7.6
  - Supports explicit `--fixed-version` override for organizations tracking specific
    backported Red Hat RHSA errata releases.

Strictly read-only passive version check via public Keycloak HTTP/HTTPS metadata
(`/admin/master/console/`, `/realms/master/.well-known/openid-configuration`, `/`)
or supplied version string. Never initiates login flows, modifies sessions, or
interacts with identity provider brokers.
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
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


KEYCLOAK_CVES: List[str] = ["CVE-2026-127227"]
DEFAULT_FIXED_VERSION: Tuple[int, int, int] = (26, 5, 0)
DEFAULT_FIXED_SUMMARY = "26.5.0 (or Red Hat Build of Keycloak 26.4 / RH-SSO 7.6 RHSA errata)"


def parse_keycloak_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a Keycloak / Red Hat Build of Keycloak / RH-SSO version string into
    (major, minor, patch).
    Examples:
      - '26.4.0' -> (26, 4, 0)
      - '26.4' -> (26, 4, 0)
      - 'RH-SSO 7.6' -> (7, 6, 0)
      - '/resources/26.4.2/common/keycloak/patternfly.css' -> (26, 4, 2)
      - '{"version": "26.5.0"}' -> (26, 5, 0)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"/resources/v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?(?:[._-][0-9a-zA-Z]+)?/",
        r"(?:Keycloak|Red\s+Hat\s+Build\s+of\s+Keycloak|RH-SSO|Red\s+Hat\s+Single\s+Sign-On)[/\s:_-]+v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?(?:[._-][0-9a-zA-Z]+)?\b",
        r'"version"\s*:\s*"v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?(?:[._-][0-9a-zA-Z]+)?"',
        r"^\s*v?(\d{1,2})\.(\d{1,2})(?:\.(\d{1,3}))?(?:[._-][0-9a-zA-Z]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE | re.MULTILINE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return None


def format_keycloak_version(version: Tuple[int, int, int]) -> str:
    return f"{version[0]}.{version[1]}.{version[2]}"


def is_keycloak_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate a parsed Keycloak / RH-SSO version tuple against CVE-2026-127227.
    Returns (is_vulnerable, fixed_version, reason).
    """
    ver_str = format_keycloak_version(version)

    if fixed_override is not None:
        fixed_str = format_keycloak_version(fixed_override)
        if version < fixed_override:
            return (
                True,
                fixed_str,
                f"Keycloak {ver_str} is below supplied patched threshold {fixed_str} for CVE-2026-127227 (CVSS v3.1: 9.6).",
            )
        return (
            False,
            fixed_str,
            f"Keycloak {ver_str} meets or exceeds supplied patched threshold {fixed_str} for CVE-2026-127227.",
        )

    if version[0] == 7:
        return (
            True,
            "Red Hat Single Sign-On 7.6 RHSA errata (or upgrade to patched Keycloak >= 26.5.0)",
            f"Red Hat Single Sign-On {ver_str} falls within the affected RH-SSO 7.x advisory scope for CVE-2026-127227 (CVSS v3.1: 9.6).",
        )

    if version < DEFAULT_FIXED_VERSION:
        return (
            True,
            DEFAULT_FIXED_SUMMARY,
            (
                f"Keycloak / Red Hat Build of Keycloak {ver_str} is below {format_keycloak_version(DEFAULT_FIXED_VERSION)} "
                f"and within the affected advisory scope (including 26.4) for CVE-2026-127227 (CVSS v3.1: 9.6)."
            ),
        )

    return (
        False,
        format_keycloak_version(DEFAULT_FIXED_VERSION),
        f"Keycloak {ver_str} is at or above patched baseline {format_keycloak_version(DEFAULT_FIXED_VERSION)} for CVE-2026-127227.",
    )


class KeycloakIdpBrokerAuditPlugin(BasePlugin):
    name = "keycloak_idp_broker_cve_2026_127227_audit"
    description = (
        "Passive version compliance check for Keycloak / Red Hat Build of Keycloak and "
        "RH-SSO Identity Provider broker authentication bypass (CVE-2026-127227, CVSS 9.6)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "keycloak_idp_broker_cve_2026_127227_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-127227",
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

    def _probe_version(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Passively extract Keycloak version from standard public endpoints and static asset paths."""
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        probe_paths = [
            "/admin/master/console/",
            "/realms/master/.well-known/openid-configuration",
            "/auth/realms/master/.well-known/openid-configuration",
            "/",
        ]
        for path in probe_paths:
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "text/html,application/json,*/*",
                },
                method="GET",
            )
            body = ""
            server_hdr = ""
            location_hdr = ""
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    server_hdr = resp.headers.get("Server", "")
                    location_hdr = resp.headers.get("Location", "")
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as e:
                try:
                    server_hdr = e.headers.get("Server", "") if e.headers else ""
                    location_hdr = e.headers.get("Location", "") if e.headers else ""
                    body = e.read(32768).decode("utf-8", errors="ignore")
                except Exception:
                    body = ""
            except Exception as e:
                evidence.append(f"Passive HTTP GET {url} failed: {e}")
                continue

            body_lower = body.lower()
            is_keycloak = (
                "keycloak" in body_lower
                or "keycloak" in server_hdr.lower()
                or "/realms/" in location_hdr.lower()
                or ("issuer" in body_lower and "/realms/" in body_lower and "authorization_endpoint" in body_lower)
                or "kc-header" in body_lower
            )
            if not is_keycloak:
                continue

            parsed = (
                parse_keycloak_version(server_hdr)
                or parse_keycloak_version(body)
                or parse_keycloak_version(location_hdr)
            )
            if parsed:
                ver_str = format_keycloak_version(parsed)
                evidence.append(f"Passively extracted Keycloak version from {url}: {ver_str}")
                return ver_str, evidence
            evidence.append(f"Keycloak fingerprint observed at {url}, but exact version is concealed.")

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("keycloak_version") or self.options.get("version")
        raw_fixed = self.options.get("fixed_version")
        fixed_override = parse_keycloak_version(str(raw_fixed)) if raw_fixed else None
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied keycloak_version option: {raw_version}")
        elif self.target:
            raw_version, probe_ev = self._probe_version(self._build_base_url(), timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(KEYCLOAK_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Keycloak version "
                    "(provide --version from Keycloak Admin Console > Server Info or package inventory)."
                ),
                "remediation": (
                    f"Apply the Red Hat Build of Keycloak / RH-SSO security errata for CVE-2026-127227 "
                    f"or upgrade to {DEFAULT_FIXED_SUMMARY}."
                ),
                "evidence": evidence,
            }

        parsed = parse_keycloak_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(KEYCLOAK_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Keycloak version format: '{raw_version}'.",
                "remediation": f"Upgrade Keycloak to {DEFAULT_FIXED_SUMMARY}.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_keycloak_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = format_keycloak_version(parsed)

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(KEYCLOAK_CVES),
                "severity": "CRITICAL",
                "cvss": 9.6,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": (
                    f"{reason} Note: operational exposure requires identity provider (IdP) "
                    "brokering enabled on a realm."
                ),
                "remediation": (
                    f"Upgrade to {fixed} (pass --fixed-version if tracking a specific backported "
                    "Red Hat RHSA errata release) and review realms using Identity Provider brokering."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(KEYCLOAK_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Keycloak CVE-2026-127227 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="keycloak_version", help="Override detected Keycloak version (e.g. 26.4.0 or 7.6)")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional backported patched version threshold (e.g. 26.4.5)")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.keycloak_version:
        opts["keycloak_version"] = args.keycloak_version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    print(KeycloakIdpBrokerAuditPlugin(args.target, opts).run_audit())
