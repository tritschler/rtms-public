#!/usr/bin/env python3
"""
RTMS Audit Plugin — Apache HTTP Server (mod_http2) Race Condition Compliance Audit
Target CVE:
  - CVE-2026-137827 (CVSS v3.1: 9.8, Critical): Race condition (CWE-362) in host
    name lookups within Apache HTTP Server's `mod_http2` module that can lead to
    heap memory corruption, child process crash (DoS), and potential remote code
    execution (RCE) when HTTP/2 is enabled together with reverse DNS lookups
    (`HostnameLookups On/Double` or `Require host`).

Affected Versions:
  - Apache HTTP Server 2.4.17 through 2.4.71 (fixed upstream in 2.4.72+, or via
    vendor backported errata such as Red Hat RHSA-2026:113684).

Strictly read-only passive compliance check via HTTP/HTTPS `Server` header
metadata, passive TLS ALPN (`h2`) negotiation detection, optional read-only local
Apache configuration inspection, or supplied version string. Does NOT send
concurrent HTTP/2 requests, trigger race conditions, or modify server state.
"""

import argparse
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


APACHE_HTTPD_CVES: List[str] = ["CVE-2026-137827"]
MIN_AFFECTED_VERSION: Tuple[int, int, int] = (2, 4, 17)
MAX_AFFECTED_VERSION: Tuple[int, int, int] = (2, 4, 71)
FIXED_VERSION: Tuple[int, int, int] = (2, 4, 72)
FIXED_VERSION_STR = "2.4.72"


def parse_apache_httpd_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an Apache HTTP Server version string into (major, minor, patch).
    Examples:
      - '2.4.71' -> (2, 4, 71)
      - 'Server: Apache/2.4.62 (Red Hat Enterprise Linux)' -> (2, 4, 62)
      - 'Apache/2.4.72 (Unix) OpenSSL/3.2.2' -> (2, 4, 72)
      - 'httpd-2.4.58-1.el9' -> (2, 4, 58)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"\bApache/(\d+)\.(\d+)\.(\d+)\b",
        r"\bhttpd[-/\s]+v?(\d+)\.(\d+)\.(\d+)\b",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def is_apache_httpd_version_vulnerable(
    version: Tuple[int, int, int],
    fixed_override: Optional[Tuple[int, int, int]] = None,
) -> Tuple[bool, str, str]:
    """
    Evaluate an Apache HTTP Server version tuple against CVE-2026-137827.
    Affected upstream range: 2.4.17 through 2.4.71 (fixed in 2.4.72+).
    If `fixed_override` is supplied (e.g. for vendor backports), checks
    MIN_AFFECTED_VERSION <= version < fixed_override.
    Returns (is_vulnerable, fixed_version_str, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"
    threshold = fixed_override if fixed_override else FIXED_VERSION
    fixed_str = f"{threshold[0]}.{threshold[1]}.{threshold[2]}"

    if MIN_AFFECTED_VERSION <= version < threshold:
        return (
            True,
            fixed_str,
            (
                f"Apache HTTP Server {ver_str} is within the affected range "
                f"(2.4.17 to < {fixed_str}) for CVE-2026-137827 (mod_http2 reverse DNS "
                f"lookup race condition; CVSS v3.1 9.8, fixed upstream in 2.4.72+)."
            ),
        )

    return (
        False,
        fixed_str,
        (
            f"Apache HTTP Server {ver_str} is outside the affected range "
            f"(2.4.17–2.4.71) for CVE-2026-137827."
        ),
    )


class ApacheHttpdAuditPlugin(BasePlugin):
    name = "apache_httpd_cve_2026_137827_audit"
    description = (
        "Passive version and HTTP/2 (ALPN h2) compliance check for Apache HTTP Server "
        "mod_http2 hostname lookup race condition (CVE-2026-137827, CVSS 9.8)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "apache_httpd_cve_2026_137827_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-137827",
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

    def _probe_alpn_http2(self, base_url: str, timeout: int) -> Tuple[Optional[bool], List[str]]:
        """Passively check whether TLS ALPN negotiates HTTP/2 ('h2')."""
        evidence: List[str] = []
        parsed_url = urllib.parse.urlparse(base_url)
        if parsed_url.scheme.lower() != "https" or not parsed_url.hostname:
            return None, evidence

        host = parsed_url.hostname
        port = parsed_url.port or 443
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                    proto = tls_sock.selected_alpn_protocol()
                    if proto == "h2":
                        evidence.append(f"Passive TLS ALPN on {host}:{port} negotiated 'h2' (HTTP/2 active).")
                        return True, evidence
                    evidence.append(
                        f"Passive TLS ALPN on {host}:{port} negotiated '{proto or 'none'}' (HTTP/2 not negotiated)."
                    )
                    return False, evidence
        except Exception as e:
            evidence.append(f"Passive TLS ALPN check on {host}:{port} unavailable: {e}")
            return None, evidence

    def _probe_http_server_header(self, base_url: str, timeout: int) -> Tuple[Optional[str], Optional[bool], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        url = f"{base_url}/"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "RTMS-Compliance-Audit/1.0", "Accept": "*/*"},
            method="HEAD",
        )
        server_hdr = ""
        upgrade_hdr = ""
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                server_hdr = resp.headers.get("Server", "") or ""
                upgrade_hdr = resp.headers.get("Upgrade", "") or ""
        except urllib.error.HTTPError as e:
            if e.headers:
                server_hdr = e.headers.get("Server", "") or ""
                upgrade_hdr = e.headers.get("Upgrade", "") or ""
        except Exception as e:
            evidence.append(f"Passive HTTP HEAD probe {url} failed: {e}")
            return None, None, evidence

        http2_active, alpn_ev = self._probe_alpn_http2(base_url, timeout)
        evidence.extend(alpn_ev)
        if http2_active is None and "h2c" in upgrade_hdr.lower():
            http2_active = True
            evidence.append(f"HTTP Upgrade header advertises '{upgrade_hdr}'.")

        if server_hdr:
            evidence.append(f"HTTP Server header on {url}: {server_hdr}")
            if "apache" in server_hdr.lower():
                parsed = parse_apache_httpd_version(server_hdr)
                if parsed:
                    return f"{parsed[0]}.{parsed[1]}.{parsed[2]}", http2_active, evidence
        return None, http2_active, evidence

    def _inspect_local_config(self, config_dir: str) -> List[str]:
        """Read-only inspection of local Apache configuration for exposure indicators."""
        findings: List[str] = []
        if not config_dir or not os.path.isdir(config_dir):
            return findings
        for root, _, files in os.walk(config_dir):
            for fname in sorted(files):
                if not fname.endswith((".conf", ".load")):
                    continue
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read(262144)
                except Exception:
                    continue
                if re.search(r"^\s*HostnameLookups\s+(On|Double)\b", content, re.IGNORECASE | re.MULTILINE):
                    findings.append(f"Exposure indicator: HostnameLookups enabled in {fname}")
                if re.search(r"^\s*Require\s+host\b", content, re.IGNORECASE | re.MULTILINE):
                    findings.append(f"Exposure indicator: 'Require host' directive found in {fname}")
                if re.search(r"^\s*Protocols\b.*\bh2\b", content, re.IGNORECASE | re.MULTILINE):
                    findings.append(f"Exposure indicator: HTTP/2 ('h2') enabled in {fname}")
        return findings

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip

        timeout = int(self.options.get("timeout", 8))
        raw_version = self.options.get("apache_version") or self.options.get("version")
        fixed_override_raw = self.options.get("fixed_version")
        config_dir = self.options.get("config_dir") or (
            self.target if os.path.isdir(self.target) else ""
        )
        http2_active: Optional[bool] = self.options.get("http2_enabled")
        evidence: List[str] = []

        if config_dir:
            evidence.extend(self._inspect_local_config(str(config_dir)))

        if raw_version:
            evidence.append(f"Using supplied apache_version option: {raw_version}")
        elif self.target and not os.path.isdir(self.target):
            raw_version, probed_h2, probe_ev = self._probe_http_server_header(self._build_base_url(), timeout)
            evidence.extend(probe_ev)
            if http2_active is None:
                http2_active = probed_h2

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APACHE_HTTPD_CVES),
                "severity": "INFO",
                "finding": (
                    "Could not passively determine Apache HTTP Server version "
                    "(ServerTokens may hide version; provide --version from `httpd -v` or package inventory)."
                ),
                "remediation": (
                    f"Upgrade Apache HTTP Server to {FIXED_VERSION_STR}+ (or apply vendor backported errata "
                    "such as Red Hat RHSA-2026:113684) and disable HostnameLookups / Require host if not required."
                ),
                "evidence": evidence,
            }

        parsed = parse_apache_httpd_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(APACHE_HTTPD_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Apache HTTP Server version format: '{raw_version}'.",
                "remediation": f"Upgrade Apache HTTP Server to {FIXED_VERSION_STR}+ or apply vendor security errata.",
                "evidence": evidence,
            }

        fixed_override = parse_apache_httpd_version(str(fixed_override_raw)) if fixed_override_raw else None
        vuln, fixed, reason = is_apache_httpd_version_vulnerable(parsed, fixed_override=fixed_override)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            h2_note = ""
            if http2_active is True:
                h2_note = " HTTP/2 (ALPN h2) was passively confirmed active on the target."
            elif http2_active is False:
                h2_note = " HTTP/2 (ALPN h2) was not negotiated on the probed endpoint (verify mod_http2 status on all vhosts)."
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(APACHE_HTTPD_CVES),
                "severity": "CRITICAL",
                "cvss": 9.8,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "http2_active": http2_active,
                "finding": reason + h2_note,
                "remediation": (
                    f"Upgrade Apache HTTP Server to {fixed}+ immediately (or apply vendor backported errata "
                    "such as Red Hat RHSA-2026:113684). As an immediate mitigation, ensure HostnameLookups is Off "
                    "and avoid 'Require host' directives on HTTP/2-enabled virtual hosts."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(APACHE_HTTPD_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "http2_active": http2_active,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Apache HTTP Server CVE-2026-137827 Passive Compliance Audit")
    parser.add_argument("--target", required=True, help="Target URL/hostname or local Apache config directory")
    parser.add_argument("--version", dest="apache_version", help="Override detected Apache version (e.g. 2.4.71)")
    parser.add_argument("--fixed-version", dest="fixed_version", help="Optional patched version threshold for vendor backports")
    parser.add_argument("--config-dir", dest="config_dir", help="Optional local Apache configuration directory (read-only)")
    args = parser.parse_args()
    opts: Dict[str, str] = {}
    if args.apache_version:
        opts["apache_version"] = args.apache_version
    if args.fixed_version:
        opts["fixed_version"] = args.fixed_version
    if args.config_dir:
        opts["config_dir"] = args.config_dir
    print(ApacheHttpdAuditPlugin(args.target, opts).run_audit())
