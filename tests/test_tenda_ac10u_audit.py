from plugins.tenda_ac10u.tenda_ac10u_cve_2026_138091_audit import (
    TendaAC10UAuditPlugin,
    is_tenda_ac10u_vulnerable,
    parse_tenda_ac10u_firmware,
)


def test_parse_tenda_ac10u_firmware():
    assert parse_tenda_ac10u_firmware("15.03.06.48") == (15, 3, 6, 48)
    assert parse_tenda_ac10u_firmware("15.03.06.48_multi_TDE01") == (15, 3, 6, 48)
    assert parse_tenda_ac10u_firmware("15.03.06.49") == (15, 3, 6, 49)
    assert parse_tenda_ac10u_firmware("") is None


def test_is_tenda_ac10u_vulnerable():
    assert is_tenda_ac10u_vulnerable((15, 3, 6, 48))[0] is True
    assert is_tenda_ac10u_vulnerable((15, 3, 6, 49))[0] is False


def test_tenda_ac10u_run_audit():
    res_v = TendaAC10UAuditPlugin("192.168.0.1", {"firmware_version": "15.03.06.48_multi_TDE01"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138091" in res_v["cve"]
    assert "CVE-2026-138090" in res_v["cve"]
    assert "CVE-2026-138082" in res_v["cve"]

    res_ok = TendaAC10UAuditPlugin("192.168.0.1", {"firmware_version": "15.03.06.49"}).run_audit()
    assert res_ok["status"] == "OK"
