#!/usr/bin/env python3
"""
RTMS Audit Plugin — RabbitMQ Management OIDC Token Proxy Authentication Compliance Audit
Target CVE:
  - CVE-2026-144233 (CVSS v4.0: 9.1, Critical): RabbitMQ rabbitmq-server lacks caller
    authentication on the management plugin's `/js/oidc-oauth/token-endpoint` proxy.

Affected Versions:
  - RabbitMQ 4.2.9 to < 4.2.13 (Fixed in 4.2.13+)
  - RabbitMQ 4.3.3 to < 4.3.8  (Fixed in 4.3.8+)
  - RabbitMQ 4.4.0 to < 4.4.1  (Fixed in 4.4.1+)

Strictly read-only passive version compliance check via AMQP 0-9-1 server properties
handshake, public HTTP management metadata (/api/auth, /api/overview, /), or supplied
RabbitMQ version string.
"""

import argparse
import json
import re
import socket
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


RABBITMQ_CVES: List[str] = ["CVE-2026-144233"]


def parse_rabbitmq_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse a RabbitMQ version string into (major, minor, patch).
    Examples:
      - '4.2.12' -> (4, 2, 12)
      - 'RabbitMQ 4.3.7' -> (4, 3, 7)
      - '{"rabbitmq_version": "4.4.0"}' -> (4, 4, 0)
    """
    if not text:
        return None

    patterns = [
        r'["\']rabbitmq_version["\']\s*:\s*["\']v?(\d+)\.(\d+)\.(\d+)[^"\']*["\']',
        r"\bRabbitMQ[/\s:_-]+v?(\d+)\.(\d+)\.(\d+)\b",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[+\-][A-Za-z0-9._\-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, text.strip(), re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def parse_amqp_start_version(raw_bytes: bytes) -> Optional[str]:
    """
    Passively extract the RabbitMQ version from an AMQP 0-9-1 Connection.Start frame
    server_properties table.
    """
    if not raw_bytes or b"RabbitMQ" not in raw_bytes:
        return None
    m = re.search(rb"versionS.{4}(\d+\.\d+\.\d+)", raw_bytes, re.DOTALL)
    if m:
        return m.group(1).decode("ascii", errors="ignore")
    m_alt = re.search(rb"RabbitMQ.{0,120}?(\d+\.\d+\.\d+)", raw_bytes, re.DOTALL)
    if m_alt:
        return m_alt.group(1).decode("ascii", errors="ignore")
    return None


def is_rabbitmq_version_vulnerable(
    version: Tuple[int, int, int],
) -> Tuple[bool, str, str]:
    """
    Return (is_vulnerable, fixed_version, reason) for CVE-2026-144233:
      - 4.2.9 <= v < 4.2.13: Vulnerable (fixed in 4.2.13)
      - 4.3.3 <= v < 4.3.8:  Vulnerable (fixed in 4.3.8)
      - 4.4.0 <= v < 4.4.1:  Vulnerable (fixed in 4.4.1)
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if (4, 2, 9) <= version < (4, 2, 13):
        return (
            True,
            "4.2.13",
            f"RabbitMQ {ver_str} falls in affected range 4.2.9–4.2.12 for CVE-2026-144233.",
        )

    if (4, 3, 3) <= version < (4, 3, 8):
        return (
            True,
            "4.3.8",
            f"RabbitMQ {ver_str} falls in affected range 4.3.3–4.3.7 for CVE-2026-144233.",
        )

    if (4, 4, 0) <= version < (4, 4, 1):
        return (
            True,
            "4.4.1",
            f"RabbitMQ {ver_str} is affected by CVE-2026-144233 (fixed in 4.4.1).",
        )

    if (version[0], version[1]) == (4, 2):
        fixed = "4.2.13"
    elif (version[0], version[1]) == (4, 3):
        fixed = "4.3.8"
    else:
        fixed = "4.4.1"

    return (
        False,
        fixed,
        f"RabbitMQ {ver_str} is not within the affected ranges for CVE-2026-144233.",
    )


class RabbitMQAuditPlugin(BasePlugin):
    name = "rabbitmq_cve_2026_144233_audit"
    description = (
        "Passive version compliance check for RabbitMQ management plugin OIDC/OAuth2 "
        "token-endpoint proxy authentication bypass (CVE-2026-144233, CVSS 9.1)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "rabbitmq_cve_2026_144233_audit",
            "description": (
                "Passive version compliance check for RabbitMQ management plugin OIDC/OAuth2 "
                "token-endpoint proxy authentication bypass (CVE-2026-144233, CVSS 9.1)"
            ),
            "severity": "CRITICAL",
            "cve": "CVE-2026-144233",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _extract_host(self) -> str:
        t = self.target.strip()
        t = re.sub(r"^https?://", "", t, flags=re.IGNORECASE)
        t = t.split("/")[0]
        return t.split(":")[0]

    def _build_mgmt_url(self) -> str:
        t = self.target.strip().rstrip("/")
        if t.startswith("http://") or t.startswith("https://"):
            return t
        port = int(self.options.get("port", 15672))
        scheme = "https" if port in (443, 8443, 15671) or self.options.get("ssl", False) else "http"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            return f"{scheme}://{t}"
        return f"{scheme}://{t}" if ":" in t else f"{scheme}://{t}:{port}"

    def _probe_amqp_banner(self, host: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        amqp_port = int(self.options.get("amqp_port", 5672))
        try:
            sock = socket.create_connection((host, amqp_port), timeout=timeout)
            try:
                sock.sendall(b"AMQP\x00\x00\x09\x01")
                raw = sock.recv(2048)
            finally:
                sock.close()
            ver = parse_amqp_start_version(raw)
            if ver:
                evidence.append(f"RabbitMQ version extracted passively from AMQP {host}:{amqp_port}: {ver}")
                return ver, evidence
            if raw:
                evidence.append(f"AMQP endpoint {host}:{amqp_port} responded without RabbitMQ version string")
        except Exception as e:
            evidence.append(f"Passive AMQP probe {host}:{amqp_port} failed: {e}")
        return None, evidence

    def _probe_http_management(self, base_url: str, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in ("/api/overview", "/api/auth", "/"):
            url = f"{base_url}{path}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "RTMS-Compliance-Audit/1.0",
                    "Accept": "application/json, text/html, */*",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    headers_blob = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
                    body = resp.read(65536).decode("utf-8", errors="ignore")
            except Exception as e:
                evidence.append(f"HTTP probe {url} failed: {e}")
                continue

            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    if path == "/api/auth" and data.get("oauth_enabled") is True:
                        evidence.append("RabbitMQ management /api/auth reports oauth_enabled=true")
                    rmq_ver = data.get("rabbitmq_version")
                    if rmq_ver:
                        parsed = parse_rabbitmq_version(str(rmq_ver))
                        if parsed:
                            ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                            evidence.append(f"RabbitMQ version extracted from {path}: {ver_str}")
                            return ver_str, evidence
            except json.JSONDecodeError:
                pass

            combined = f"{headers_blob}\n{body}"
            if "rabbitmq" in combined.lower():
                parsed = parse_rabbitmq_version(combined)
                if parsed:
                    ver_str = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
                    evidence.append(f"RabbitMQ version extracted passively from {path}: {ver_str}")
                    return ver_str, evidence

        return None, evidence

    def run_audit(self, target_ip: str = "", target_services: object = None, credentials: object = None) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 6))
        raw_version = self.options.get("rabbitmq_version") or self.options.get("version")
        evidence: List[str] = []

        if raw_version:
            evidence.append(f"Using supplied rabbitmq_version option: {raw_version}")
        else:
            raw_version, http_ev = self._probe_http_management(self._build_mgmt_url(), timeout)
            evidence.extend(http_ev)
            if not raw_version:
                raw_version, amqp_ev = self._probe_amqp_banner(self._extract_host(), timeout)
                evidence.extend(amqp_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(RABBITMQ_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine RabbitMQ server version.",
                "remediation": (
                    "Check installed rabbitmq-server version (`rabbitmqctl version`) and upgrade "
                    "to 4.2.13+, 4.3.8+, or 4.4.1+."
                ),
                "evidence": evidence,
            }

        parsed = parse_rabbitmq_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(RABBITMQ_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized RabbitMQ version format: '{raw_version}'.",
                "remediation": "Upgrade rabbitmq-server to 4.2.13+, 4.3.8+, or 4.4.1+.",
                "evidence": evidence,
            }

        vuln, fixed, reason = is_rabbitmq_version_vulnerable(parsed)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": list(RABBITMQ_CVES),
                "severity": "CRITICAL",
                "cvss": 9.1,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": f"Upgrade rabbitmq-server to version {fixed} or later immediately.",
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(RABBITMQ_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RabbitMQ CVE-2026-144233 Passive Version Compliance Audit")
    parser.add_argument("--target", required=True, help="Target management URL or hostname")
    parser.add_argument("--version", dest="rabbitmq_version", help="Override detected RabbitMQ version string")
    args = parser.parse_args()
    opts = {"rabbitmq_version": args.rabbitmq_version} if args.rabbitmq_version else {}
    print(RabbitMQAuditPlugin(args.target, opts).run_audit())
