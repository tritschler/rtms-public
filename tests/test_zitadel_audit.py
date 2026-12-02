from plugins.zitadel.zitadel_cve_2026_140409_audit import (
    ZitadelAuditPlugin,
    is_zitadel_version_vulnerable,
    parse_zitadel_version,
)


def test_parse_zitadel_version():
    assert parse_zitadel_version("4.20.2") == (4, 20, 2)
    assert parse_zitadel_version("v4.20.3") == (4, 20, 3)
    assert parse_zitadel_version('{"version": "4.19.1"}') == (4, 19, 1)
    assert parse_zitadel_version("ZITADEL/4.0.0") == (4, 0, 0)
    assert parse_zitadel_version("") is None


def test_is_zitadel_version_vulnerable():
    assert is_zitadel_version_vulnerable((3, 5, 0))[0] is False
    assert is_zitadel_version_vulnerable((4, 0, 0)) == (True, "4.20.3")
    assert is_zitadel_version_vulnerable((4, 20, 2)) == (True, "4.20.3")
    assert is_zitadel_version_vulnerable((4, 20, 3))[0] is False
    assert is_zitadel_version_vulnerable((4, 21, 0))[0] is False


def test_zitadel_run_audit():
    res_v = ZitadelAuditPlugin("https://iam.example.com", {"zitadel_version": "4.20.2"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-140409" in res_v["cve"]
    assert "CVE-2026-140412" in res_v["cve"]
    assert res_v["fixed_version"] == "4.20.3"

    res_ok = ZitadelAuditPlugin("https://iam.example.com", {"zitadel_version": "4.20.3"}).run_audit()
    assert res_ok["status"] == "OK"
