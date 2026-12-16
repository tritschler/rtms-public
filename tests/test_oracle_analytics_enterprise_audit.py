from plugins.oracle_analytics_enterprise.oracle_analytics_enterprise_cve_2026_127583_audit import (
    OracleAnalyticsEnterpriseAuditPlugin,
    evaluate_oracle_app_version,
    parse_oracle_app_version,
)


def test_parse_oracle_app_version():
    assert parse_oracle_app_version("11.2.26") == ((11, 2, 26), "11.2.26", "hyperion")
    assert parse_oracle_app_version("12.2.1.4.0") == ((12, 2, 1, 4, 0), "12.2.1.4.0", "obiee")
    assert parse_oracle_app_version("26.01.0.0.0") == ((26, 1, 0, 0, 0), "26.01.0.0.0", "obiee")
    assert parse_oracle_app_version("5.6.28.3") == ((5, 6, 28, 3), "5.6.28.3", "opera5")
    assert parse_oracle_app_version("") is None


def test_evaluate_oracle_app_version():
    assert evaluate_oracle_app_version((11, 2, 26), "11.2.26", "hyperion")[:3] == (True, ["CVE-2026-127583"], 9.9)
    assert evaluate_oracle_app_version((11, 2, 27), "11.2.27", "hyperion")[0] is False

    assert evaluate_oracle_app_version((8, 2, 0, 0, 0), "8.2.0.0.0", "obiee")[:3] == (True, ["CVE-2026-127566"], 9.1)
    assert evaluate_oracle_app_version((26, 1, 0, 0, 0), "26.01.0.0.0", "obiee")[:3] == (True, ["CVE-2026-127566"], 9.1)
    assert evaluate_oracle_app_version((26, 2, 0, 0, 0), "26.02.0.0.0", "obiee")[0] is False

    assert evaluate_oracle_app_version((5, 6, 27, 9), "5.6.27.9", "opera5")[:3] == (True, ["CVE-2026-127581"], 9.0)
    assert evaluate_oracle_app_version((5, 6, 27, 10), "5.6.27.10", "opera5")[0] is False
    assert evaluate_oracle_app_version((5, 6, 28, 3), "5.6.28.3", "opera5")[:3] == (True, ["CVE-2026-127581"], 9.0)
    assert evaluate_oracle_app_version((5, 6, 28, 4), "5.6.28.4", "opera5")[0] is False


def test_oracle_analytics_enterprise_run_audit():
    res_hyp = OracleAnalyticsEnterpriseAuditPlugin("hyp.example.local", {"oracle_version": "11.2.26"}).run_audit()
    assert res_hyp["status"] == "Vulnerable"
    assert res_hyp["cve"] == ["CVE-2026-127583"]
    assert res_hyp["cvss"] == 9.9

    res_bi = OracleAnalyticsEnterpriseAuditPlugin("bi.example.local", {"oracle_version": "12.2.1.4.0", "product": "obiee"}).run_audit()
    assert res_bi["status"] == "Vulnerable"
    assert res_bi["cve"] == ["CVE-2026-127566"]

    res_op = OracleAnalyticsEnterpriseAuditPlugin("opera.example.local", {"oracle_version": "5.6.28.2"}).run_audit()
    assert res_op["status"] == "Vulnerable"
    assert res_op["cve"] == ["CVE-2026-127581"]

    res_ok = OracleAnalyticsEnterpriseAuditPlugin("opera.example.local", {"oracle_version": "5.6.28.4"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = OracleAnalyticsEnterpriseAuditPlugin("bi.example.local", {"oracle_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
