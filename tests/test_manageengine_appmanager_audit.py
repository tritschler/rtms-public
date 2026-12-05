from plugins.manageengine_appmanager.manageengine_appmanager_cve_2026_121827_audit import (
    ManageEngineAppManagerAuditPlugin,
    is_appmanager_build_vulnerable,
    parse_appmanager_build,
)


def test_parse_appmanager_build():
    assert parse_appmanager_build("182800") == 182800
    assert parse_appmanager_build("Build No: 182700") == 182700
    assert parse_appmanager_build('{"buildNumber": "182801"}') == 182801
    assert parse_appmanager_build("ManageEngine Applications Manager 18.2 (Build 182500)") == 182500
    assert parse_appmanager_build("/webclient/common.js?build=179900") == 179900
    assert parse_appmanager_build("2026") is None
    assert parse_appmanager_build("") is None


def test_is_appmanager_build_vulnerable():
    vuln_max, fixed, cves, cvss = is_appmanager_build_vulnerable(182800)
    assert vuln_max is True
    assert fixed == "182801+"
    assert cves == ["CVE-2026-121827"]
    assert cvss == 9.8

    assert is_appmanager_build_vulnerable(172500)[0] is True
    assert is_appmanager_build_vulnerable(182801)[0] is False
    assert is_appmanager_build_vulnerable(182900)[0] is False


def test_appmanager_run_audit():
    res_v = ManageEngineAppManagerAuditPlugin(
        "https://appmanager.example.com:8443", {"appmanager_build": "182800"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-121827"]
    assert res_v["cvss"] == 9.8

    res_ok = ManageEngineAppManagerAuditPlugin(
        "https://appmanager.example.com:8443", {"appmanager_build": "182900"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_inc = ManageEngineAppManagerAuditPlugin(
        "https://appmanager.example.com:8443", {"appmanager_build": "unknown"}
    ).run_audit()
    assert res_inc["status"] == "Inconclusive"
