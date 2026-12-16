from plugins.glpi_server_var_auth.glpi_server_var_auth_cve_2026_133468_audit import (
    GlpiServerVarAuthAuditPlugin,
    is_glpi_version_vulnerable,
    parse_glpi_version,
)


def test_parse_glpi_version():
    assert parse_glpi_version("11.0.11") == (11, 0, 11)
    assert parse_glpi_version("0.71") == (0, 71, 0)
    assert parse_glpi_version("12.0.0") == (12, 0, 0)
    assert parse_glpi_version("GLPI 11.0.12 Copyright (C) Teclib") == (11, 0, 12)
    assert parse_glpi_version('<link href="/css/palettes/auror.min.css?v=10.0.18">') == (10, 0, 18)
    assert parse_glpi_version("") is None


def test_is_glpi_version_vulnerable():
    assert is_glpi_version_vulnerable((0, 70, 2))[0] is False
    assert is_glpi_version_vulnerable((0, 71, 0))[:2] == (True, "11.0.12")
    assert is_glpi_version_vulnerable((10, 0, 16))[:2] == (True, "11.0.12")
    assert is_glpi_version_vulnerable((11, 0, 11))[:2] == (True, "11.0.12")
    assert is_glpi_version_vulnerable((11, 0, 12))[0] is False
    assert is_glpi_version_vulnerable((11, 1, 0))[0] is False
    assert is_glpi_version_vulnerable((12, 0, 0))[:2] == (True, "12.0.1")
    assert is_glpi_version_vulnerable((12, 0, 1))[0] is False


def test_glpi_server_var_auth_run_audit():
    res_vuln_11 = GlpiServerVarAuthAuditPlugin("https://glpi.example.local", {"glpi_version": "11.0.11"}).run_audit()
    assert res_vuln_11["status"] == "Vulnerable"
    assert res_vuln_11["cve"] == ["CVE-2026-133468"]
    assert res_vuln_11["cvss"] == 9.2
    assert res_vuln_11["fixed_version"] == "11.0.12"

    res_vuln_12 = GlpiServerVarAuthAuditPlugin("https://glpi.example.local", {"glpi_version": "12.0.0"}).run_audit()
    assert res_vuln_12["status"] == "Vulnerable"
    assert res_vuln_12["fixed_version"] == "12.0.1"

    res_ok = GlpiServerVarAuthAuditPlugin("https://glpi.example.local", {"glpi_version": "12.0.1"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = GlpiServerVarAuthAuditPlugin("https://glpi.example.local", {"glpi_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
