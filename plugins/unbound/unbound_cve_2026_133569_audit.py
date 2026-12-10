#!/usr/bin/env python3
"""
RTMS Audit Plugin — NLnet Labs Unbound DNS-over-QUIC (DoQ) Multi-CVE Compliance Audit
Target CVEs:
  - CVE-2026-133569 (CVSS v4.0: 9.3, Critical): Use-after-free in DNS-over-QUIC (DoQ)
    stream lookup during mesh query jostling affecting NLnet Labs Unbound 1.22.0 through 1.26.2.
  - CVE-2026-133557 (CVSS v4.0: 9.3, Critical): Premature free of DNS-over-QUIC (DoQ)
    client answer buffer (unaccounted 2-byte length prefix) affecting NLnet Labs Unbound
    1.22.0 through 1.26.2.

Affected Versions:
  - NLnet Labs Unbound 1.22.0 through 1.26.2 (< 1.26.3), when compiled with DoQ support
    (--with-libngtcp2) and configured with quic-port.

Fixed Version:
  - NLnet Labs Unbound 1.26.3+

Strictly read-only passive compliance check via standard DNS CHAOS TXT query
(`version.bind`), optional read-only `unbound.conf` inspection, or supplied version
string. Does NOT send malformed QUIC/DNS packets or alter resolver configuration.
"""

import argparse
import os
import re
import socket
import struct
from typing import Dict, List, Optional, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:
        def __init__(self, target: str = "", options: Optional[Dict] = None):
            self.target = target
            self.options = options or {}


UNBOUND_CVES: List[str] = [
    "CVE-2026-133569",
    "CVE-2026-133557",
]
MIN_AFFECTED_VERSION: Tuple[int, int, int] = (1, 22, 0)
MIN_PATCHED_VERSION: Tuple[int, int, int] = (1, 26, 3)
RECOMMENDED_FIXED_VERSION = "1.26.3"


def parse_unbound_version(text: str) -> Optional[Tuple[int, int, int]]:
    """
    Parse an NLnet Labs Unbound version string into (major, minor, patch).
    Examples:
      - '1.26.2' -> (1, 26, 2)
      - 'unbound 1.22.0' -> (1, 22, 0)
      - 'Version 1.24.1' -> (1, 24, 1)
      - 'unbound 1.26.3-1+deb13u1' -> (1, 26, 3)
    """
    if not text:
        return None

    clean = text.strip()
    patterns = [
        r"unbound[\s/:_-]+v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*version[\s:]+v?(\d+)\.(\d+)\.(\d+)",
        r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-[A-Za-z0-9.+_-]+)?\s*$",
    ]
    for pat in patterns:
        m = re.search(pat, clean, re.IGNORECASE)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def parse_unbound_conf_doq(conf_text: str) -> Optional[bool]:
    """
    Inspect read-only unbound.conf text to determine whether DNS-over-QUIC (DoQ)
    appears to be enabled (`quic-port:` or `interface: ...@853`).
    Returns True if active DoQ configuration directives are found, False otherwise.
    """
    if not conf_text:
        return None
    for raw_line in conf_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if re.match(r"^quic-port\s*:\s*\d+", line, re.IGNORECASE):
            return True
        if re.match(r"^interface\s*:\s*\S+@853\b", line, re.IGNORECASE):
            return True
    return False


def build_chaos_version_query(txid: int = 0x5254) -> bytes:
    """Build a standard RFC 1035 DNS query for `version.bind` (QTYPE=TXT, QCLASS=CH)."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = b"\x07version\x04bind\x00"
    question = struct.pack("!HH", 16, 3)  # TXT (16), CH (3)
    return header + qname + question


def _skip_dns_name(packet: bytes, offset: int) -> Optional[int]:
    """Advance offset past a DNS domain name (supporting RFC 1035 compression pointers)."""
    length = len(packet)
    visited = 0
    while offset < length and visited < 128:
        label_len = packet[offset]
        if label_len == 0:
            return offset + 1
        if (label_len & 0xC0) == 0xC0:
            if offset + 2 > length:
                return None
            return offset + 2
        offset += 1 + label_len
        visited += 1
    return None


def parse_chaos_txt_response(packet: bytes, expected_txid: Optional[int] = None) -> Optional[str]:
    """Extract the first CHAOS TXT answer string from a raw DNS response packet."""
    if len(packet) < 12:
        return None
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != (expected_txid & 0xFFFF):
        return None
    if (flags & 0x8000) == 0 or ancount == 0:
        return None

    offset = 12
    for _ in range(qdcount):
        next_off = _skip_dns_name(packet, offset)
        if next_off is None or next_off + 4 > len(packet):
            return None
        offset = next_off + 4

    for _ in range(ancount):
        next_off = _skip_dns_name(packet, offset)
        if next_off is None or next_off + 10 > len(packet):
            return None
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[next_off : next_off + 10])
        rdata_start = next_off + 10
        rdata_end = rdata_start + rdlength
        if rdata_end > len(packet):
            return None
        if rtype == 16 and rclass == 3:
            chunks: List[str] = []
            pos = rdata_start
            while pos < rdata_end:
                slen = packet[pos]
                pos += 1
                if pos + slen > rdata_end:
                    break
                chunks.append(packet[pos : pos + slen].decode("utf-8", errors="ignore"))
                pos += slen
            if chunks:
                return "".join(chunks).strip()
        offset = rdata_end
    return None


def is_unbound_version_vulnerable(
    version: Tuple[int, int, int],
    doq_enabled: Optional[bool] = None,
) -> Tuple[bool, List[str], str, str]:
    """
    Evaluate an Unbound version tuple against CVE-2026-133569 and CVE-2026-133557.
    Returns (is_vulnerable, matching_cves, fixed_version, reason).
    """
    ver_str = f"{version[0]}.{version[1]}.{version[2]}"

    if MIN_AFFECTED_VERSION <= version < MIN_PATCHED_VERSION:
        if doq_enabled is False:
            return (
                False,
                [],
                RECOMMENDED_FIXED_VERSION,
                (
                    f"NLnet Labs Unbound {ver_str} is within the 1.22.0–1.26.2 range for "
                    "CVE-2026-133569 and CVE-2026-133557, but DNS-over-QUIC (DoQ) is reported "
                    f"disabled (mitigated). Upgrading to {RECOMMENDED_FIXED_VERSION}+ is still recommended."
                ),
            )
        doq_note = (
            "DNS-over-QUIC (DoQ) is enabled"
            if doq_enabled is True
            else "exposure applies when compiled with --with-libngtcp2 and quic-port is configured"
        )
        return (
            True,
            list(UNBOUND_CVES),
            RECOMMENDED_FIXED_VERSION,
            (
                f"NLnet Labs Unbound {ver_str} (1.22.0–1.26.2) is affected by "
                f"{', '.join(UNBOUND_CVES)} (DNS-over-QUIC stream UAF / premature answer buffer "
                f"free; CVSS v4.0 9.3, fixed in {RECOMMENDED_FIXED_VERSION}; {doq_note})."
            ),
        )

    if version >= MIN_PATCHED_VERSION:
        return (
            False,
            [],
            RECOMMENDED_FIXED_VERSION,
            (
                f"NLnet Labs Unbound {ver_str} meets or exceeds patched release "
                f"{RECOMMENDED_FIXED_VERSION} (compliant for CVE-2026-133569 and CVE-2026-133557)."
            ),
        )

    return (
        False,
        [],
        RECOMMENDED_FIXED_VERSION,
        (
            f"NLnet Labs Unbound {ver_str} is below 1.22.0 and outside the reported "
            f"1.22.0–1.26.2 DoQ vulnerability range; upgrading to {RECOMMENDED_FIXED_VERSION}+ is recommended."
        ),
    )


class UnboundAuditPlugin(BasePlugin):
    name = "unbound_cve_2026_133569_audit"
    description = (
        "Passive version compliance check for NLnet Labs Unbound DNS-over-QUIC (DoQ) "
        "memory management flaws (CVE-2026-133569 / CVE-2026-133557, CVSS 9.3)"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": "unbound_cve_2026_133569_audit",
            "description": self.description,
            "severity": "CRITICAL",
            "cve": "CVE-2026-133569, CVE-2026-133557",
            "version": "1.0.0",
        }

    def check_requirements(self, target_ip: str = "", target_services: object = None) -> bool:
        return True

    def _extract_host_port(self) -> Tuple[str, int]:
        raw = self.target.strip()
        raw = re.sub(r"^[a-z]+://", "", raw, flags=re.IGNORECASE).split("/", 1)[0]
        default_port = int(self.options.get("port", 53))
        if ":" in raw and not raw.startswith("["):
            host_part, port_part = raw.rsplit(":", 1)
            if port_part.isdigit():
                return host_part, int(port_part)
        return raw.strip("[]"), default_port

    def _probe_dns_version(self, host: str, port: int, timeout: int) -> Tuple[Optional[str], List[str]]:
        evidence: List[str] = []
        txid = 0x5254
        query = build_chaos_version_query(txid)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(query, (host, port))
                data, _ = sock.recvfrom(4096)
            txt = parse_chaos_txt_response(data, expected_txid=txid)
            if txt:
                evidence.append(f"DNS CHAOS version.bind TXT response from {host}:{port}: {txt}")
                if "unbound" in txt.lower():
                    parsed = parse_unbound_version(txt)
                    if parsed:
                        return f"{parsed[0]}.{parsed[1]}.{parsed[2]}", evidence
                else:
                    evidence.append("CHAOS version.bind response does not identify Unbound.")
            else:
                evidence.append(f"No CHAOS version.bind TXT answer returned by {host}:{port}.")
        except Exception as e:
            evidence.append(f"UDP DNS CHAOS query to {host}:{port} failed: {e}")
        return None, evidence

    def _parse_doq_option(self, evidence: List[str]) -> Optional[bool]:
        val = self.options.get("doq_enabled")
        if isinstance(val, bool):
            evidence.append(f"Using supplied doq_enabled option: {val}")
            return val
        if isinstance(val, str) and val.strip():
            lowered = val.strip().lower()
            if lowered in ("true", "1", "yes"):
                evidence.append("Using supplied doq_enabled option: True")
                return True
            if lowered in ("false", "0", "no"):
                evidence.append("Using supplied doq_enabled option: False")
                return False

        conf_path = self.options.get("config_path")
        if conf_path and os.path.isfile(str(conf_path)):
            try:
                with open(str(conf_path), "r", encoding="utf-8", errors="ignore") as f:
                    conf_text = f.read(262144)
                detected = parse_unbound_conf_doq(conf_text)
                evidence.append(f"Read-only config check ({conf_path}): doq_enabled={detected}")
                return detected
            except Exception as e:
                evidence.append(f"Could not read config_path {conf_path}: {e}")
        return None

    def run_audit(
        self, target_ip: str = "", target_services: object = None, credentials: object = None
    ) -> Dict:
        if target_ip and not getattr(self, "target", ""):
            self.target = target_ip
        timeout = int(self.options.get("timeout", 5))
        raw_version = self.options.get("unbound_version") or self.options.get("version")
        evidence: List[str] = []

        doq_enabled = self._parse_doq_option(evidence)

        if raw_version:
            evidence.append(f"Using supplied unbound_version option: {raw_version}")
        else:
            host, port = self._extract_host_port()
            raw_version, probe_ev = self._probe_dns_version(host, port, timeout)
            evidence.extend(probe_ev)

        if not raw_version:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(UNBOUND_CVES),
                "severity": "INFO",
                "finding": "Could not passively determine NLnet Labs Unbound version.",
                "remediation": (
                    "Check installed version locally via `unbound -V` (and verify whether "
                    "`--with-libngtcp2` / `quic-port` are configured) and upgrade to "
                    f"{RECOMMENDED_FIXED_VERSION} or later."
                ),
                "evidence": evidence,
            }

        parsed = parse_unbound_version(str(raw_version))
        if not parsed:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Inconclusive",
                "cve": list(UNBOUND_CVES),
                "severity": "INFO",
                "finding": f"Unrecognized Unbound version format: '{raw_version}'.",
                "remediation": f"Upgrade NLnet Labs Unbound to version {RECOMMENDED_FIXED_VERSION} or later.",
                "evidence": evidence,
            }

        vuln, matched_cves, fixed, reason = is_unbound_version_vulnerable(parsed, doq_enabled=doq_enabled)
        ver_display = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"

        if vuln:
            return {
                "plugin": self.name,
                "target": self.target,
                "status": "Vulnerable",
                "cve": matched_cves,
                "severity": "CRITICAL",
                "cvss": 9.3,
                "detected_version": ver_display,
                "fixed_version": fixed,
                "finding": reason,
                "remediation": (
                    f"Upgrade NLnet Labs Unbound to version {fixed} or later immediately. "
                    "As a temporary mitigation if immediate patching is not possible, disable "
                    "DNS-over-QUIC listeners (`quic-port` / `@853` QUIC interfaces)."
                ),
                "evidence": evidence,
            }

        return {
            "plugin": self.name,
            "target": self.target,
            "status": "OK",
            "cve": list(UNBOUND_CVES),
            "severity": "NONE",
            "detected_version": ver_display,
            "fixed_version": fixed,
            "finding": reason,
            "remediation": "No action required.",
            "evidence": evidence,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="NLnet Labs Unbound CVE-2026-133569 / CVE-2026-133557 Passive Version Audit"
    )
    parser.add_argument("--target", required=True, help="Target DNS resolver hostname or IP")
    parser.add_argument("--port", type=int, default=53, help="DNS port (default: 53)")
    parser.add_argument(
        "--version",
        dest="unbound_version",
        help="Override detected Unbound version (e.g. 1.26.2)",
    )
    parser.add_argument(
        "--doq-enabled",
        dest="doq_enabled",
        choices=["true", "false"],
        help="Specify whether DNS-over-QUIC (quic-port) is enabled",
    )
    parser.add_argument(
        "--config-path",
        dest="config_path",
        help="Optional path to local unbound.conf for read-only DoQ configuration check",
    )
    args = parser.parse_args()
    opts: Dict[str, object] = {"port": args.port}
    if args.unbound_version:
        opts["unbound_version"] = args.unbound_version
    if args.doq_enabled:
        opts["doq_enabled"] = args.doq_enabled
    if args.config_path:
        opts["config_path"] = args.config_path
    print(UnboundAuditPlugin(args.target, opts).run_audit())
