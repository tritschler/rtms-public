from plugins.dlink_dir629.dlink_dir629_cve_2026_138199_audit import (
    DLinkDIR629AuditPlugin,
    is_dlink_dir629_vulnerable,
    parse_dlink_dir629_firmware,
)


def test_parse_dlink_dir629_firmware():
    assert parse_dlink_dir629_firmware("1.03.B01 CN") == (1, 3, 1)
    assert parse_dlink_dir629_firmware("1.03.B02") == (1, 3, 2)
    assert parse_dlink_dir629_firmware("") is None


def test_is_dlink_dir629_vulnerable():
    assert is_dlink_dir629_vulnerable((1, 3, 1))[0] is True
    assert is_dlink_dir629_vulnerable((1, 3, 2))[0] is False


def test_dlink_dir629_run_audit():
    res_v = DLinkDIR629AuditPlugin("192.168.0.1", {"firmware_version": "1.03.B01 CN"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138199" in res_v["cve"]

    res_ok = DLinkDIR629AuditPlugin("192.168.0.1", {"firmware_version": "1.03.B02"}).run_audit()
    assert res_ok["status"] == "OK"
