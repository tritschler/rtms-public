#!/usr/bin/env python3
"""
RTMS Audit Plugin — Cloudflare 1.1.1.1 DNS Dependency & Readiness Audit

Reference:
  - Non-CVE Compliance & Readiness Check (Belgium Cloudflare 1.1.1.1 shutdown,
    effective January 1, 2027).

Strictly read-only, pure-Python (zero external dependencies, zero subprocess calls)
passive audit that identifies hosts or IoT devices relying on Cloudflare public DNS
resolvers (1.1.1.1 / 1.0.0.1 / 1.1.1.2 / 1.0.0.2 / 1.1.1.3 / 1.0.0.3 and IPv6
equivalents) over DNS (53), DoT (853), or DoH/HTTPS (443).

Supported modes:
  1) Offline libpcap (.pcap) analysis (`--target capture.pcap` or `--pcap capture.pcap`):
     Parses Ethernet frames (including 802.1Q / QinQ VLAN tags), IPv4, IPv6, UDP, TCP.
  2) Read-only DNS config inspection (`--target /etc` or `--target /path/to/resolv.conf`):
     Checks `resolv.conf` for hardcoded Cloudflare nameserver entries.
  3) Custom resolver list via `--resolvers 1.1.1.1,1.0.0.1` (default: Cloudflare IPv4/IPv6).
"""

import argparse
import ipaddress
import json
import os
import re
import struct
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    from core.plugin_base import BasePlugin
except ImportError:

    class BasePlugin:  # type: ignore
        def __init__(self, target: str = "", options: Optional[Dict[str, Any]] = None):
            self.target = target
            self.options = options or {}


ADVISORY_ID = "RTMS-DNS-CF-2027"
DEFAULT_WATCHED_RESOLVERS: Dict[str, str] = {
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "1.1.1.2": "Cloudflare DNS (Malware Blocking)",
    "1.0.0.2": "Cloudflare DNS (Malware Blocking)",
    "1.1.1.3": "Cloudflare DNS (Family)",
    "1.0.0.3": "Cloudflare DNS (Family)",
    "2606:4700:4700::1111": "Cloudflare DNS (IPv6)",
    "2606:4700:4700::1001": "Cloudflare DNS (IPv6)",
    "2606:4700:4700::1112": "Cloudflare DNS (IPv6 Malware)",
    "2606:4700:4700::1002": "Cloudflare DNS (IPv6 Malware)",
    "2606:4700:4700::1113": "Cloudflare DNS (IPv6 Family)",
    "2606:4700:4700::1003": "Cloudflare DNS (IPv6 Family)",
}
DEFAULT_WATCHED_PORTS: Set[int] = {53, 853, 443}
_PROTO_NAMES: Dict[int, str] = {6: "TCP", 17: "UDP"}


def _canonical_ip(raw_ip: str) -> str:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return raw_ip.strip()


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _port_service_label(port: int) -> str:
    if port == 53:
        return "DNS"
    if port == 853:
        return "DoT"
    if port == 443:
        return "DoH/HTTPS"
    return f"PORT-{port}"


@dataclass
class ResolverHit:
    src_ip: str
    src_mac: str
    dst_ip: str
    resolver_label: str
    proto: str
    dst_port: int
    service: str
    packet_count: int = 0
    first_seen_ts: float = 0.0
    last_seen_ts: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "src_mac": self.src_mac,
            "dst_ip": self.dst_ip,
            "resolver_label": self.resolver_label,
            "proto": self.proto,
            "dst_port": self.dst_port,
            "service": self.service,
            "packet_count": self.packet_count,
            "first_seen_ts": self.first_seen_ts,
            "last_seen_ts": self.last_seen_ts,
        }


def parse_ethernet_ip_transport(
    frame: bytes, linktype: int = 1
) -> Optional[Tuple[str, str, str, int, int]]:
    """
    Parse an Ethernet (DLT_EN10MB=1) frame into:
      (src_mac, src_ip, dst_ip, ip_proto, dst_port)
    Supports IEEE 802.1Q / QinQ VLAN tags, IPv4, IPv6, UDP and TCP.
    """
    if linktype != 1 or len(frame) < 14:
        return None

    src_mac = _format_mac(frame[6:12])
    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = 14

    while eth_type in (0x8100, 0x88A8):
        if len(frame) < offset + 4:
            return None
        eth_type = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
        offset += 4

    if eth_type == 0x0800:  # IPv4
        if len(frame) < offset + 20:
            return None
        ver_ihl = frame[offset]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(frame) < offset + ihl:
            return None
        ip_proto = frame[offset + 9]
        src_ip = str(ipaddress.IPv4Address(frame[offset + 12 : offset + 16]))
        dst_ip = str(ipaddress.IPv4Address(frame[offset + 16 : offset + 20]))
        l4_offset = offset + ihl
    elif eth_type == 0x86DD:  # IPv6
        if len(frame) < offset + 40:
            return None
        if (frame[offset] >> 4) != 6:
            return None
        ip_proto = frame[offset + 6]
        src_ip = str(ipaddress.IPv6Address(frame[offset + 8 : offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(frame[offset + 24 : offset + 40]))
        l4_offset = offset + 40
    else:
        return None

    if ip_proto not in _PROTO_NAMES or len(frame) < l4_offset + 4:
        return None

    dst_port = struct.unpack("!H", frame[l4_offset + 2 : l4_offset + 4])[0]
    return (src_mac, src_ip, dst_ip, ip_proto, dst_port)


def analyze_pcap_file(
    pcap_path: str,
    watched_resolvers: Optional[Dict[str, str]] = None,
    watched_ports: Optional[Iterable[int]] = None,
) -> List[ResolverHit]:
    """
    Analyze a classic libpcap (.pcap) file and return aggregated hits for devices
    contacting any IP in `watched_resolvers` on any port in `watched_ports`.
    """
    resolvers_map = {
        _canonical_ip(ip): label
        for ip, label in (watched_resolvers or DEFAULT_WATCHED_RESOLVERS).items()
    }
    ports: Set[int] = set(watched_ports) if watched_ports is not None else set(DEFAULT_WATCHED_PORTS)
    agg: Dict[Tuple[str, str, str, int, int], ResolverHit] = {}

    with open(pcap_path, "rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            raise ValueError(f"Invalid pcap file (truncated global header): {pcap_path}")

        magic = ghdr[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ts_div = "<", 1_000_000.0
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ts_div = ">", 1_000_000.0
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ts_div = "<", 1_000_000_000.0
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ts_div = ">", 1_000_000_000.0
        else:
            raise ValueError(f"Unsupported pcap magic header: {magic.hex()}")

        linktype = struct.unpack(f"{endian}I", ghdr[20:24])[0]

        while True:
            phdr = fh.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", phdr)
            frame = fh.read(incl_len)
            if len(frame) < incl_len:
                break

            parsed = parse_ethernet_ip_transport(frame, linktype=linktype)
            if not parsed:
                continue

            src_mac, src_ip, dst_ip, ip_proto, dst_port = parsed
            dst_canon = _canonical_ip(dst_ip)
            if dst_canon not in resolvers_map or dst_port not in ports:
                continue

            ts = ts_sec + (ts_sub / ts_div)
            key = (src_ip, src_mac, dst_canon, ip_proto, dst_port)
            if key not in agg:
                agg[key] = ResolverHit(
                    src_ip=src_ip,
                    src_mac=src_mac,
                    dst_ip=dst_canon,
                    resolver_label=resolvers_map[dst_canon],
                    proto=_PROTO_NAMES[ip_proto],
                    dst_port=dst_port,
                    service=_port_service_label(dst_port),
                    packet_count=1,
                    first_seen_ts=ts,
                    last_seen_ts=ts,
                )
            else:
                hit = agg[key]
                hit.packet_count += 1
                if ts < hit.first_seen_ts:
                    hit.first_seen_ts = ts
                if ts > hit.last_seen_ts:
                    hit.last_seen_ts = ts

    return sorted(agg.values(), key=lambda h: (-h.packet_count, h.src_ip, h.dst_ip, h.dst_port))


def inspect_resolv_conf(
    path: str, watched_resolvers: Optional[Dict[str, str]] = None
) -> List[Dict[str, str]]:
    """
    Read-only inspection of a resolv.conf file for hardcoded watched nameservers.
    """
    resolvers_map = {
        _canonical_ip(ip): label
        for ip, label in (watched_resolvers or DEFAULT_WATCHED_RESOLVERS).items()
    }
    findings: List[Dict[str, str]] = []
    if not os.path.isfile(path):
        return findings

    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            clean = line.split("#", 1)[0].strip()
            m = re.match(r"^nameserver\s+(\S+)", clean, re.IGNORECASE)
            if not m:
                continue
            ns = _canonical_ip(m.group(1))
            if ns in resolvers_map:
                findings.append({"file": path, "nameserver": ns, "resolver_label": resolvers_map[ns]})
    return findings


class CloudflareDnsReadinessAuditPlugin(BasePlugin):
    name = "cloudflare_dns_readiness_audit"
    description = (
        "Passive readiness audit detecting LAN/IoT devices or local DNS configs relying on "
        "Cloudflare 1.1.1.1 / 1.0.0.1 resolvers (DNS 53, DoT 853, DoH 443) ahead of service shutdown"
    )
    author = "RTMS Security Team"
    version = "1.0.0"

    def __init__(self, target: str = "", options: Optional[Dict[str, Any]] = None):
        self.target = target
        self.options = options or {}
        self.info = {
            "name": self.name,
            "description": self.description,
            "severity": "MEDIUM",
            "cve": None,
            "version": self.version,
        }

    def check_requirements(self, target_ip: str = "", target_services: Any = None) -> bool:
        return True

    def run_audit(
        self, target_ip: str = "", target_services: Any = None, credentials: Any = None
    ) -> Dict[str, Any]:
        target = self.options.get("pcap") or self.target or target_ip
        custom_list = self.options.get("resolvers")
        if isinstance(custom_list, str) and custom_list.strip():
            watched = {
                _canonical_ip(ip): "Watched Resolver"
                for ip in custom_list.split(",")
                if ip.strip()
            }
        elif isinstance(custom_list, dict):
            watched = custom_list
        else:
            watched = DEFAULT_WATCHED_RESOLVERS

        if not target:
            return {
                "plugin": self.name,
                "advisory": ADVISORY_ID,
                "status": "Inconclusive",
                "severity": "INFO",
                "finding": "No .pcap file or resolv.conf path provided.",
                "remediation": (
                    "Provide a .pcap capture (`--pcap capture.pcap`) collected on a router/SPAN port "
                    "or a local DNS config path (`--target /etc/resolv.conf`)."
                ),
            }

        if os.path.isfile(target) and target.lower().endswith(".pcap"):
            try:
                hits = analyze_pcap_file(target, watched_resolvers=watched)
            except Exception as exc:
                return {
                    "plugin": self.name,
                    "advisory": ADVISORY_ID,
                    "target": target,
                    "status": "Error",
                    "severity": "INFO",
                    "finding": f"Failed to parse pcap file: {exc}",
                }

            if hits:
                return {
                    "plugin": self.name,
                    "advisory": ADVISORY_ID,
                    "target": target,
                    "status": "Warning",
                    "severity": "MEDIUM",
                    "finding": (
                        f"Detected {len(hits)} source-to-resolver flow(s) targeting watched "
                        "Cloudflare DNS resolvers (1.1.1.1 / 1.0.0.1)."
                    ),
                    "hits": [h.to_dict() for h in hits],
                    "remediation": (
                        "Update affected devices/DHCP settings to use an alternative resolver "
                        "(e.g. Quad9 9.9.9.9, DNS4EU, or ISP DNS), or apply outbound port 53 DNAT "
                        "redirection (e.g. DNS Director on compatible routers)."
                    ),
                }

            return {
                "plugin": self.name,
                "advisory": ADVISORY_ID,
                "target": target,
                "status": "OK",
                "severity": "NONE",
                "finding": "No traffic to watched Cloudflare DNS resolvers found in capture.",
                "hits": [],
                "remediation": "No action required.",
            }

        resolv_path = os.path.join(target, "resolv.conf") if os.path.isdir(target) else target
        if os.path.isfile(resolv_path):
            matches = inspect_resolv_conf(resolv_path, watched_resolvers=watched)
            if matches:
                return {
                    "plugin": self.name,
                    "advisory": ADVISORY_ID,
                    "target": resolv_path,
                    "status": "Warning",
                    "severity": "MEDIUM",
                    "finding": (
                        f"Found {len(matches)} Cloudflare DNS nameserver entry/entries in {resolv_path}."
                    ),
                    "config_matches": matches,
                    "remediation": (
                        "Replace hardcoded Cloudflare DNS entries with an alternative resolver "
                        "(e.g. Quad9 9.9.9.9, DNS4EU, or ISP/internal DNS)."
                    ),
                }
            return {
                "plugin": self.name,
                "advisory": ADVISORY_ID,
                "target": resolv_path,
                "status": "OK",
                "severity": "NONE",
                "finding": f"No watched Cloudflare DNS nameserver entries found in {resolv_path}.",
                "config_matches": [],
                "remediation": "No action required.",
            }

        return {
            "plugin": self.name,
            "advisory": ADVISORY_ID,
            "target": target,
            "status": "Inconclusive",
            "severity": "INFO",
            "finding": f"Target '{target}' is neither a .pcap capture nor a readable resolv.conf path.",
            "remediation": (
                "Capture traffic on a router/SPAN port using `tcpdump -i <iface> -w capture.pcap "
                "'dst host 1.1.1.1 or dst host 1.0.0.1 or dst host 2606:4700:4700::1111'` "
                "and re-run with `--pcap capture.pcap`."
            ),
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Passive Cloudflare 1.1.1.1 DNS dependency & readiness audit (pure Python, .pcap / resolv.conf)"
    )
    parser.add_argument(
        "--target",
        default="",
        help="Path to a .pcap capture file, resolv.conf file, or directory containing resolv.conf",
    )
    parser.add_argument("--pcap", default="", help="Alias for specifying a .pcap capture file")
    parser.add_argument(
        "--resolvers",
        default="",
        help="Optional comma-separated list of resolver IPs to watch (default: Cloudflare IPv4/IPv6)",
    )
    args = parser.parse_args()
    opts: Dict[str, Any] = {}
    if args.pcap:
        opts["pcap"] = args.pcap
    if args.resolvers:
        opts["resolvers"] = args.resolvers
    print(json.dumps(CloudflareDnsReadinessAuditPlugin(args.target, opts).run_audit(), indent=2))
