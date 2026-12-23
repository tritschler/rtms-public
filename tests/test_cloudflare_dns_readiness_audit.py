import ipaddress
import struct

from plugins.cloudflare_dns_readiness.cloudflare_dns_readiness_audit import (
    CloudflareDnsReadinessAuditPlugin,
    analyze_pcap_file,
    inspect_resolv_conf,
)


def _build_eth_ipv4_udp(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    vlan_id=None,
) -> bytes:
    eth = dst_mac + src_mac
    if vlan_id is not None:
        eth += struct.pack("!HH", 0x8100, vlan_id)
    eth += struct.pack("!H", 0x0800)
    udp = struct.pack("!HHHH", src_port, dst_port, 8, 0)
    total_len = 20 + len(udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0,
        0,
        64,
        17,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return eth + ip + udp


def _write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
            fh.write(frame)


def test_cloudflare_dns_pcap_warning_and_ok(tmp_path):
    tv_mac = b"\xaa\xbb\xcc\xdd\xee\x01"
    gw_mac = b"\x11\x22\x33\x44\x55\x66"

    pcap_cf = tmp_path / "cf.pcap"
    _write_pcap(
        pcap_cf,
        [
            _build_eth_ipv4_udp(tv_mac, gw_mac, "192.168.1.42", "1.1.1.1", 51234, 53, vlan_id=10),
            _build_eth_ipv4_udp(tv_mac, gw_mac, "192.168.1.42", "9.9.9.9", 51235, 53),
        ],
    )
    hits = analyze_pcap_file(str(pcap_cf))
    assert len(hits) == 1
    assert hits[0].dst_ip == "1.1.1.1"
    assert hits[0].src_ip == "192.168.1.42"

    res_warn = CloudflareDnsReadinessAuditPlugin(str(pcap_cf)).run_audit()
    assert res_warn["status"] == "Warning"
    assert res_warn["advisory"] == "RTMS-DNS-CF-2027"
    assert len(res_warn["hits"]) == 1

    pcap_ok = tmp_path / "ok.pcap"
    _write_pcap(
        pcap_ok,
        [_build_eth_ipv4_udp(tv_mac, gw_mac, "192.168.1.42", "9.9.9.9", 51235, 53)],
    )
    res_ok = CloudflareDnsReadinessAuditPlugin(str(pcap_ok)).run_audit()
    assert res_ok["status"] == "OK"


def test_cloudflare_dns_resolv_conf(tmp_path):
    rc = tmp_path / "resolv.conf"
    rc.write_text("# test\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n", encoding="utf-8")
    matches = inspect_resolv_conf(str(rc))
    assert len(matches) == 1
    assert matches[0]["nameserver"] == "1.1.1.1"

    res = CloudflareDnsReadinessAuditPlugin(str(tmp_path)).run_audit()
    assert res["status"] == "Warning"
    assert len(res["config_matches"]) == 1
