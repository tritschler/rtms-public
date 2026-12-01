#!/usr/bin/env python3
"""
RTMS Audit Plugin — FreeIPA & 389 Directory Server Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-108122 (CVSS 9.8, Critical): FreeIPA predictable NT hash validation flaw
    when NT hash generation is disabled.
  - CVE-2026-115422 (CVSS 9.8, Critical): 389 Directory Server VLV attribute access
    control bypass (Red Hat Directory Server 11–13 / 389-ds-base).
  - CVE-2026-90958 (CVSS 9.1, Critical): FreeIPA account-lockout failure counter bypass
    for SMB/NTLM authentication when AD-trust/SMB support is enabled.
  - CVE-2026-107934 (CVSS 9.1, Critical): FreeIPA Kerberos principal uniqueness
    whitespace normalization flaw.

Strictly read-only passive version check via LDAP RootDSE vendorVersion, FreeIPA web
metadata, or supplied version string.
"""

import argparse
import re
import socket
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


FREEIPA_CVES: List[str] = ["CVE-2026-108122", "CVE-2026-90958", "CVE-2026-107934"]
DS389_CVES: List[str] = ["CVE-2026-115422"]
ALL_FREEIPA_389DS_CVES: List[str] = [
    "CVE-2026-108122",
    "CVE-2026-115422",
    "CVE-2026-90958",
    "CVE-2026-107934",
]

# Minimal read-only LDAPv3 RootDSE SearchRequest asking only for vendorVersion & vendorName
_LDAP_ROOTDSE_SEARCH = bytes.fromhex(
    "303c"  # SEQUENCE
    "020101"  # messageID = 1
    "6337"  # SearchRequest
    "0400"  # baseObject = ""
    "0a0100"  # scope = baseObject (0)
    "0a0100"  # derefAliases = neverDerefAliases (0)
    "020101"  # sizeLimit = 1
    "020105"  # timeLimit = 5
    "010100"  # typesOnly = FALSE
    "870b6f626a656374436c617373"  # filter: (objectClass=*)
    "301b"  # attributes
    "040d76656e646f7256657273696f6e"  # "vendorVersion"
    "040a76656e646f724e616d65"  # "vendorName"
)


def parse_freeipa_389ds_version(
    text: str, explicit_product: Optional[str] = None
) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """
    Parse a FreeIPA, 389 Directory Server, or Red Hat Directory Server version string into
    (normalized_product, (major, minor, patch)).
    Normalized products: 'freeipa', '389-ds', 'rhds'.
    """
    if not text:
        return None

    low = text.lower()
    prod = (explicit_product or "").strip().lower() or None
    if prod in ("389", "389ds", "389-ds-base", "389-directory"):
        prod = "389-ds"
    elif prod in ("redhat-ds", "redhat_directory_server", "directory_server"):
        prod = "rhds"
    elif prod in ("ipa", "idm", "redhat-idm"):
        prod = "freeipa"

    if not prod:
        if "389-directory" in low or "389-ds" in low or "389 directory" in low:
            prod = "389-ds"
        elif "red hat directory server" in low or "rhds" in low:
            prod = "rhds"
        elif "freeipa" in low or "ipa-" in low or "identity management" in low:
            prod = "freeipa"

    # Match explicit product/version banners first
    banner_patterns = [
        ("389-ds", r"389-Directory/(\d+)\.(\d+)(?:\.(\d+))?"),
        ("389-ds", r"389-ds(?:-base)?[\s/\-_:]+v?(\d+)\.(\d+)(?:\.(\d+))?"),
        ("rhds", r"(?:Red\s+Hat\s+Directory\s+Server|RHDS)[\s/\-_:]+v?(\d+)(?:\.(\d+))?(?:\.(\d+))?"),
        ("freeipa", r"(?:FreeIPA|ipa-server)[\s/\-_:]+v?(\d+)\.(\d+)(?:\.(\d+))?"),
    ]
    for inferred, pat in banner_patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            target_prod = prod or inferred
            return target_prod, (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))

    m_generic = re.search(r"\bv?(\d+)\.(\d+)(?:\.(\d+))?\b", text.strip())
    if m_generic:
        ver = (int(m_generic.group(1)), int(m_generic.group(2)), int(m_generic.group(3) or 0))
        if not prod:
            if ver[0] in (11, 12, 13):
                prod = "rhds"
            elif ver[0] == 4:
                prod = "freeipa"
            elif ver[0] in (1, 2, 3):
                prod = "389-ds"
            else:
                prod = "freeipa"
        return prod, ver

    m_major = re.search(r"\b(11|12|13)\b", text.strip())
    if m_major and prod == "rhds":
        return "rhds", (int(m_major.group(1)), 0, 0)

    return None


def is_freeipa_389ds_vulnerable(
    product: str,
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, List[str], float]:
    """
    Evaluate compliance for FreeIPA, 389 Directory Server, and Red Hat Directory Server.
    Returns (is_vulnerable, remediation_target, matching_cves, max_cvss).
    """
    prod = product.lower()
    if fixed_override:
        fixed_str = f"{fixed_override[0]}.{fixed_override[1]}.{fixed_override[2]}"
        cves = list(ALL_FREEIPA_389DS_CVES) if prod == "freeipa" else list(DS389_CVES)
        if version < fixed_override:
            return True, fixed_str, cves, 9.8
        return False, fixed_str, [], 0.0

    if prod == "rhds":
        # Red Hat Directory Server 11, 12, 13 affected by CVE-2026-115422
        if version[0] in (11, 12, 13):
            return True, "Vendor RHSA errata (13.x+ patched / 14.0+)", list(DS389_CVES), 9.8
        return False, "14.0.0", [], 0.0

    if prod == "389-ds":
        # 389-ds-base branches prior to patched 3.2.0 / vendor errata
        if version < (3, 2, 0):
            return True, "3.2.0 (or distribution security errata)", list(DS389_CVES), 9.8
        return False, "3.2.0", [], 0.0

    # FreeIPA (includes 389 Directory Server backend on RHEL 6–10 / Fedora)
    if version < (4, 13, 0):
        return True, "4.13.0 (or RHEL IdM security errata)", list(ALL_FREEIPA_389DS_CVES), 9.8
    return False, "4.13.0", [], 0.0


class FreeIPA389DSAuditPlugin(BasePlugin):
    name = "freeipa_389ds_cve_2026_108122_audit"
    description = (
        "Passive version check for FreeIPA and 389 Directory Server critical flaws "
        "(CVE-2026-108122, CVE-2026-115422, CVE-2026-90958, CVE-2026-107934, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "freeipa_389ds_cve_2026_108122_audit",
            "description": (
                "Passive version check for FreeIPA and 389 Directory Server critical flaws "
                "(CVE-2026-108122, CVE-2026-115422, CVE-2026-90958, CVE-2026-107934, CVSS 9.8)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-108122, CVE-2026-115422, CVE-2026-90958, CVE-2026-107934",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _extract_host(self) -> str:
        t = self.target.strip()
        t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
        t = t.split("/")[0]
        return t.split(":")[0]

    def _build_base_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 443))
        scheme = "https" if port in (443, 8443) or self.options.get("ssl", True) else "http"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_ldap_rootdse(self, host: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        """Read-only LDAPv3 RootDSE query to retrieve vendorVersion if anonymously disclosed."""
        evidence: List[str] = []
        ldap_port = int(self.options.get("ldap_port", 389))
        use_ldaps = bool(self.options.get("ldaps", ldap_port == 636))

        try:
            sock = socket.create_connection((host, ldap_port), timeout=timeout)
            try:
                if use_ldaps:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.sendall(_LDAP_ROOTDSE_SEARCH)
                data = sock.recv(4096)
            finally:
                sock.close()
        except Exception as e:
            evidence.append(f"LDAP RootDSE probe {host}:{ldap_port} failed: {e}")
            return None, evidence

        text = data.decode("latin-1", errors="ignore")
        m = re.search(r"(389-Directory/\d+\.\d+(?:\.\d+)?[^\x00-\x1f]*)", text, re.IGNORECASE)
        if m:
            banner = m.group(1).strip()
            evidence.append(f"LDAP RootDSE vendorVersion: {banner}")
            return banner, evidence
        m_rh = re.search(r"(Red Hat Directory Server[^\x00-\x1f]*)", text, re.IGNORECASE)
        if m_rh:
            banner = m_rh.group(1).strip()
            evidence.append(f"LDAP RootDSE banner: {banner}")
            return banner, evidence
        return None, evidence

    def _probe_http(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/ipa/ui/", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "RTMS-Compliance-Audit/1.0"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            if "freeipa" in body.lower() or "identity management" in body.lower() or "389" in body.lower():
                parsed = parse_freeipa_389ds_version(body)
                if parsed:
                    ver_str = f"{parsed[0]} {parsed[1][0]}.{parsed[1][1]}.{parsed[1][2]}"
                    evidence.append(f"Version extracted from {path}: {ver_str}")
                    return ver_str, evidence
        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("version") or self.options.get("freeipa_version")
        explicit_product = self.options.get("product")
        fixed_override_raw = self.options.get("fixed_version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied version option: {raw_version}")
        else:
            host = self._extract_host()
            raw_version, ldap_ev = self._probe_ldap_rootdse(host, timeout)
            evidence.extend(ldap_ev)
            if not raw_version:
                raw_version, http_ev = self._probe_http(self._build_base_url(), timeout)
                evidence.extend(http_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_FREEIPA_389DS_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine FreeIPA or 389 Directory Server version.",
                "remediation": (
                    "Apply the latest Red Hat / FreeIPA and 389 Directory Server security updates "
                    "addressing CVE-2026-108122, CVE-2026-115422, CVE-2026-90958, and CVE-2026-107934."
                ),
                "evidence": evidence,
            }

        parsed = parse_freeipa_389ds_version(str(raw_version), explicit_product=explicit_product)
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(ALL_FREEIPA_389DS_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized FreeIPA / 389-DS version format: '{raw_version}'.",
                "remediation": "Verify installed FreeIPA / 389-ds-base package versions against vendor security errata.",
                "evidence": evidence,
            }

        fixed_override = None
        if fixed_override_raw:
            parsed_fixed = parse_freeipa_389ds_version(str(fixed_override_raw), explicit_product=parsed[0])
            if parsed_fixed:
                fixed_override = parsed_fixed[1]

        product, ver_tuple = parsed
        vuln, fixed_str, matching_cves, max_cvss = is_freeipa_389ds_vulnerable(
            product, ver_tuple, fixed_override=fixed_override
        )
        ver_display = f"{ver_tuple[0]}.{ver_tuple[1]}.{ver_tuple[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matching_cves,
                "severity": "CRITICAL",
                "cvss": max_cvss,
                "detected_product": product,
                "detected_version": ver_display,
                "fixed_version": fixed_str,
                "finding": (
                    f"{product} {ver_display} is potentially affected by {', '.join(matching_cves)} "
                    f"(verify vendor security errata)."
                ),
                "remediation": f"Upgrade {product} to {fixed_str} or apply official vendor security patches immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(ALL_FREEIPA_389DS_CVES),
            "severity": "NONE",
            "detected_product": product,
            "detected_version": ver_display,
            "fixed_version": fixed_str,
            "finding": f"{product} {ver_display} meets or exceeds baseline version {fixed_str}.",
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="FreeIPA & 389 Directory Server Multi-CVE Passive Audit")
    parser.add_argument("--target", required=True, help="Target URL or hostname")
    parser.add_argument("--version", dest="version", help="Override detected version string (e.g. 'FreeIPA 4.12.2' or '389-Directory/2.4.5')")
    parser.add_argument("--product", choices=["freeipa", "389-ds", "rhds"], help="Explicit product identifier")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional vendor-patched version threshold")
    args = parser.parse_args()
    opts: Dict = {}
    if args.version:
        opts["version"] = args.version
    if args.product:
        opts["product"] = args.product
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    print(FreeIPA389DSAuditPlugin(args.target, opts).run_audit())
