from plugins.dlink_r15.dlink_r15_cve_2026_138165_audit import (
    DLinkR15AuditPlugin,
    is_dlink_r15_vulnerable,
    parse_dlink_r15_firmware,
)


def test_parse_dlink_r15_firmware():
    assert parse_dlink_r15_firmware("1.22") == (1, 22, 0)
    assert parse_dlink_r15_firmware("1.23") == (1, 23, 0)
    assert parse_dlink_r15_firmware("") is None


def test_is_dlink_r15_vulnerable():
    assert is_dlink_r15_vulnerable((1, 22, 0))[0] is True
    assert is_dlink_r15_vulnerable((1, 23, 0))[0] is False


def test_dlink_r15_run_audit():
    res_v = DLinkR15AuditPlugin("192.168.0.1", {"firmware_version": "1.22"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138165" in res_v["cve"]

    res_ok = DLinkR15AuditPlugin("192.168.0.1", {"firmware_version": "1.23"}).run_audit()
    assert res_ok["status"] == "OK"
