import struct
from unittest.mock import MagicMock, patch

from plugins.unbound.unbound_cve_2026_133569_audit import (
    UnboundAuditPlugin,
    build_chaos_version_query,
    is_unbound_version_vulnerable,
    parse_chaos_txt_response,
    parse_unbound_conf_doq,
    parse_unbound_version,
)


def _make_chaos_txt_response(txid: int, txt_value: str) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    qname = b"\x07version\x04bind\x00"
    question = qname + struct.pack("!HH", 16, 3)
    raw_txt = txt_value.encode("utf-8")
    rdata = bytes([len(raw_txt)]) + raw_txt
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 3, 0, len(rdata)) + rdata
    return header + question + answer


def test_parse_unbound_version_and_conf():
    assert parse_unbound_version("1.26.2") == (1, 26, 2)
    assert parse_unbound_version("unbound 1.22.0") == (1, 22, 0)
    assert parse_unbound_version("Version 1.26.3") == (1, 26, 3)
    assert parse_unbound_version("unbound 1.24.1-1+deb13u1") == (1, 24, 1)
    assert parse_unbound_version("BIND 9.18.28") is None

    assert parse_unbound_conf_doq("server:\n  quic-port: 853\n") is True
    assert parse_unbound_conf_doq("server:\n  interface: 0.0.0.0@853\n") is True
    assert parse_unbound_conf_doq("server:\n  # quic-port: 853\n  port: 53\n") is False


def test_dns_chaos_query_and_parse():
    query = build_chaos_version_query(0x5254)
    assert len(query) > 12
    resp = _make_chaos_txt_response(0x5254, "unbound 1.26.2")
    assert parse_chaos_txt_response(resp, expected_txid=0x5254) == "unbound 1.26.2"
    assert parse_chaos_txt_response(resp, expected_txid=0x1111) is None


def test_is_unbound_version_vulnerable():
    vuln_min, cves_min, fixed, _ = is_unbound_version_vulnerable((1, 22, 0))
    assert vuln_min is True
    assert cves_min == ["CVE-2026-133569", "CVE-2026-133557"]
    assert fixed == "1.26.3"

    vuln_max, cves_max, _, _ = is_unbound_version_vulnerable((1, 26, 2), doq_enabled=True)
    assert vuln_max is True
    assert cves_max == ["CVE-2026-133569", "CVE-2026-133557"]

    vuln_mitigated, cves_mit, _, _ = is_unbound_version_vulnerable((1, 26, 2), doq_enabled=False)
    assert vuln_mitigated is False
    assert cves_mit == []

    vuln_fixed, _, _, _ = is_unbound_version_vulnerable((1, 26, 3))
    assert vuln_fixed is False

    vuln_old, _, _, _ = is_unbound_version_vulnerable((1, 21, 0))
    assert vuln_old is False


def test_unbound_run_audit_supplied_and_dns_probe(tmp_path):
    res_vuln = UnboundAuditPlugin("192.0.2.53", {"unbound_version": "1.26.2"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-133569", "CVE-2026-133557"]
    assert res_vuln["cvss"] == 9.3

    conf_file = tmp_path / "unbound.conf"
    conf_file.write_text("server:\n  port: 53\n", encoding="utf-8")
    res_mitigated = UnboundAuditPlugin(
        "192.0.2.53",
        {"unbound_version": "1.26.2", "config_path": str(conf_file)},
    ).run_audit()
    assert res_mitigated["status"] == "OK"

    res_ok = UnboundAuditPlugin("192.0.2.53", {"unbound_version": "1.26.3"}).run_audit()
    assert res_ok["status"] == "OK"

    mock_sock = MagicMock()
    mock_sock.recvfrom.return_value = (_make_chaos_txt_response(0x5254, "unbound 1.25.0"), ("192.0.2.53", 53))
    mock_sock.__enter__.return_value = mock_sock

    with patch("socket.socket", return_value=mock_sock):
        res_probe = UnboundAuditPlugin("192.0.2.53").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "1.25.0"
        assert res_probe["fixed_version"] == "1.26.3"
