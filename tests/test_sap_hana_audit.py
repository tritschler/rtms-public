from unittest.mock import MagicMock, patch

from plugins.sap_hana.sap_hana_cve_2026_120172_audit import (
    SapHanaEppAuditPlugin,
    is_sap_hana_epp_vulnerable,
    parse_sap_hana_epp_version,
)


def test_parse_sap_hana_epp_version():
    assert parse_sap_hana_epp_version("HDB 2.00") == ("hdb", "2.00", None)
    assert parse_sap_hana_epp_version("HDB 2.00.079.00") == ("hdb", "2.00", 79)
    assert parse_sap_hana_epp_version("2.00.080.00") == ("hdb", "2.00", 80)
    assert parse_sap_hana_epp_version("SAP Web Dispatcher/7.93.0 pl 310") == ("webdisp", "7.93", 310)
    assert parse_sap_hana_epp_version("WEBDISP 7.22_EXT") == ("webdisp", "7.22", None)
    assert parse_sap_hana_epp_version("CONTSERV 7.53") == ("contserv", "7.53", None)
    assert parse_sap_hana_epp_version("XS_ADVANCED_RUNTIME 1.00") == ("xsa", "1.00", None)
    assert parse_sap_hana_epp_version("SAP_EXTENDED_APP_SERVICES 1") == ("eas", "1", None)
    assert parse_sap_hana_epp_version("") is None


def test_is_sap_hana_epp_vulnerable():
    vuln_hdb, cves_hdb, cvss_hdb, _, _ = is_sap_hana_epp_vulnerable("hdb", "2.00", 79)
    assert vuln_hdb is True
    assert cves_hdb == ["CVE-2026-120172", "CVE-2026-120161"]
    assert cvss_hdb == 9.1

    assert is_sap_hana_epp_vulnerable("hdb", "2.00", 80)[0] is False

    vuln_wd, cves_wd, cvss_wd, _, _ = is_sap_hana_epp_vulnerable("webdisp", "7.93", 310)
    assert vuln_wd is True
    assert cves_wd == ["CVE-2026-120161"]
    assert cvss_wd == 9.0

    assert is_sap_hana_epp_vulnerable("webdisp", "7.93", 350)[0] is False
    assert is_sap_hana_epp_vulnerable("xsa", "1.00", None)[0] is True


def test_sap_hana_run_audit_supplied_and_probe():
    res_vuln = SapHanaEppAuditPlugin(
        "https://hana.example.local", {"sap_version": "HDB 2.00.079.00"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-120172", "CVE-2026-120161"]
    assert res_vuln["cvss"] == 9.1

    res_ok = SapHanaEppAuditPlugin(
        "https://hana.example.local", {"sap_version": "HDB 2.00.080.00"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "SAP Web Dispatcher/7.53.0 pl 1400")]
    mock_resp.read.return_value = b"SAP Server active"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = SapHanaEppAuditPlugin("https://webdisp.example.local").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["cve"] == ["CVE-2026-120161"]
