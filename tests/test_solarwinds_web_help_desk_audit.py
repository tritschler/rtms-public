from plugins.solarwinds_web_help_desk.solarwinds_web_help_desk_cve_2026_28333_audit import (
    SolarWindsWebHelpDeskAuditPlugin,
    is_solarwinds_whd_version_vulnerable,
    parse_solarwinds_whd_version,
)


def test_parse_solarwinds_whd_version():
    assert parse_solarwinds_whd_version("2026.2.1") == (2026, 2, 1)
    assert parse_solarwinds_whd_version("SolarWinds Web Help Desk 2026.2.1.45") == (2026, 2, 1)
    assert parse_solarwinds_whd_version("Web Help Desk v12.8.8") == (12, 8, 8)
    assert parse_solarwinds_whd_version('whdVersion = "2026.2.2"') == (2026, 2, 2)
    assert parse_solarwinds_whd_version("nginx/1.28.0") is None
    assert parse_solarwinds_whd_version("") is None


def test_is_solarwinds_whd_version_vulnerable():
    assert is_solarwinds_whd_version_vulnerable((12, 8, 8))[:2] == (True, "2026.2.2")
    assert is_solarwinds_whd_version_vulnerable((2026, 2, 1))[:2] == (True, "2026.2.2")
    assert is_solarwinds_whd_version_vulnerable((2026, 2, 2))[0] is False
    assert is_solarwinds_whd_version_vulnerable((2026, 3, 0))[0] is False
    assert is_solarwinds_whd_version_vulnerable((2026, 2, 2), fixed_override=(2026, 2, 3))[0] is True


def test_solarwinds_whd_run_audit():
    res_vuln = SolarWindsWebHelpDeskAuditPlugin(
        "https://helpdesk.example.local:8443", {"whd_version": "2026.2.1"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-28333", "CVE-2026-28334"]
    assert res_vuln["cvss"] == 9.9
    assert res_vuln["detected_version"] == "2026.2.1"
    assert res_vuln["fixed_version"] == "2026.2.2"

    res_ok = SolarWindsWebHelpDeskAuditPlugin(
        "https://helpdesk.example.local:8443", {"whd_version": "2026.2.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = SolarWindsWebHelpDeskAuditPlugin(
        "https://helpdesk.example.local:8443", {"whd_version": "invalid"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"
