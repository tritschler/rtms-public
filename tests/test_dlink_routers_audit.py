from plugins.dlink_routers.dlink_routers_cve_2026_138391_audit import (
    DLinkRoutersAuditPlugin,
    is_dlink_router_vulnerable,
    parse_dlink_router_firmware,
)


def test_parse_dlink_router_firmware():
    assert parse_dlink_router_firmware("DI-8100 16.07.26A1") == ("DI-8100", (16, 7, 26))
    assert parse_dlink_router_firmware("R18 1.20.B01") == ("R18", (1, 20, 1))
    assert parse_dlink_router_firmware("R95 1.04B04Beta") == ("R95", (1, 4, 4))
    assert parse_dlink_router_firmware("DSL-2640B 3.0.6.0.41") == ("DSL-2640B", (3, 0, 6, 0, 41))
    assert parse_dlink_router_firmware("DIR-X1860Z 1.0.7.260821.161908") == ("DIR-X1860Z", (1, 0, 7, 260821))
    assert parse_dlink_router_firmware("") is None


def test_is_dlink_router_vulnerable():
    assert is_dlink_router_vulnerable("DI-8100", (16, 7, 26))[0] is True
    assert is_dlink_router_vulnerable("DI-8100", (16, 7, 27))[0] is False
    assert is_dlink_router_vulnerable("R18", (1, 20, 1))[0] is True
    assert is_dlink_router_vulnerable("R18", (1, 21, 0))[0] is False
    assert is_dlink_router_vulnerable("R95", (1, 4, 4))[0] is True
    assert is_dlink_router_vulnerable("R95", (1, 5, 0))[0] is False
    assert is_dlink_router_vulnerable("DSL-2640B", (3, 0, 6, 0, 41))[0] is True
    assert is_dlink_router_vulnerable("DSL-2640B", (3, 0, 6, 0, 42))[0] is False
    assert is_dlink_router_vulnerable("DIR-X1860Z", (1, 0, 7, 260821))[0] is True
    assert is_dlink_router_vulnerable("DIR-X1860Z", (1, 0, 8, 0))[0] is False


def test_dlink_routers_run_audit():
    res_v = DLinkRoutersAuditPlugin("192.168.0.1", {"firmware_version": "DI-8100 16.07.26A1"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138391" in res_v["cve"]

    res_r18 = DLinkRoutersAuditPlugin("192.168.0.1", {"firmware_version": "R18 1.20.B01"}).run_audit()
    assert res_r18["status"] == "Vulnerable"
    assert "CVE-2026-138366" in res_r18["cve"]

    res_ok = DLinkRoutersAuditPlugin("192.168.0.1", {"firmware_version": "DI-8100 16.07.27"}).run_audit()
    assert res_ok["status"] == "OK"
