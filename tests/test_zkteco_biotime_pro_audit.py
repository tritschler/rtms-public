from plugins.zkteco_biotime_pro.zkteco_biotime_pro_cve_2026_118323_audit import (
    BIOTIME_PRO_CVES,
    ZKTecoBioTimeProAuditPlugin,
    is_biotime_pro_version_vulnerable,
    parse_biotime_pro_version,
)


def test_parse_biotime_pro_version():
    assert parse_biotime_pro_version("2.0.1") == (2, 0, 1)
    assert parse_biotime_pro_version("v2.0.2") == (2, 0, 2)
    assert parse_biotime_pro_version("ZKTeco BioTime Pro 2.0.0.1450") == (2, 0, 0)
    assert parse_biotime_pro_version('{"biotime_version": "1.9.8"}') == (1, 9, 8)
    assert parse_biotime_pro_version("BioTime Pro 2.0") == (2, 0, 0)
    assert parse_biotime_pro_version("") is None


def test_is_biotime_pro_version_vulnerable():
    vuln, fixed, cves, cvss = is_biotime_pro_version_vulnerable((2, 0, 1))
    assert vuln is True
    assert fixed == "2.0.2"
    assert set(cves) == set(BIOTIME_PRO_CVES)
    assert cvss == 9.3

    assert is_biotime_pro_version_vulnerable((1, 9, 9))[0] is True
    assert is_biotime_pro_version_vulnerable((2, 0, 2))[0] is False
    assert is_biotime_pro_version_vulnerable((2, 1, 0))[0] is False


def test_biotime_pro_run_audit():
    res_v = ZKTecoBioTimeProAuditPlugin(
        "http://biotime.example.com:8081", {"biotime_version": "2.0.1"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert set(res_v["cve"]) == {"CVE-2026-118323", "CVE-2026-118325"}
    assert res_v["cvss"] == 9.3
    assert res_v["fixed_version"] == "2.0.2"

    res_ok = ZKTecoBioTimeProAuditPlugin(
        "http://biotime.example.com:8081", {"biotime_version": "2.0.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_inc = ZKTecoBioTimeProAuditPlugin(
        "http://biotime.example.com:8081", {"biotime_version": "invalid"}
    ).run_audit()
    assert res_inc["status"] == "Inconclusive"
