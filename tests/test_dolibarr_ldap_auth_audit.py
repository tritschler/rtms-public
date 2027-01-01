from unittest.mock import MagicMock, patch

from plugins.dolibarr_ldap_auth.dolibarr_ldap_auth_cve_2026_163740_audit import (
    DolibarrLdapAuthComplianceAuditPlugin,
    evaluate_dolibarr_version,
    parse_dolibarr_version,
)


def test_parse_dolibarr_version():
    assert parse_dolibarr_version("24.0.4") == (24, 0, 4)
    assert parse_dolibarr_version(
        '<meta name="generator" content="Dolibarr 24.0.4 (https://www.dolibarr.org)">'
    ) == (24, 0, 4)
    assert parse_dolibarr_version("define('DOL_VERSION', '24.0.4');") == (24, 0, 4)
    assert parse_dolibarr_version("style.css.php?version=24.0.5") == (24, 0, 5)
    assert parse_dolibarr_version("") is None


def test_evaluate_dolibarr_version():
    assert evaluate_dolibarr_version(7, 0, 5)[0] is False
    assert evaluate_dolibarr_version(8, 0, 0)[0] is True
    assert evaluate_dolibarr_version(24, 0, 4)[0] is True
    assert evaluate_dolibarr_version(24, 0, 5)[0] is False


def test_dolibarr_run_audit_and_local_scan(tmp_path):
    res_vuln = DolibarrLdapAuthComplianceAuditPlugin(
        "erp.example.com", {"version": "24.0.4"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-163740"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "24.0.5"

    res_ok = DolibarrLdapAuthComplianceAuditPlugin(
        "erp.example.com", {"version": "24.0.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    htdocs = tmp_path / "htdocs"
    conf = htdocs / "conf"
    conf.mkdir(parents=True)
    (htdocs / "filefunc.inc.php").write_text(
        "<?php\ndefine('DOL_VERSION', '24.0.4');\n",
        encoding="utf-8",
    )
    (conf / "conf.php").write_text(
        "<?php\n$dolibarr_main_authentication='ldap';\n",
        encoding="utf-8",
    )
    res_dir = DolibarrLdapAuthComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "24.0.4"
    assert res_dir["config_indicators"]["ldap_auth_referenced"] == "true"


def test_dolibarr_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Set-Cookie": "DOLSESSID_abc=123; path=/"}
    mock_resp.read.return_value = (
        b'<html><head><meta name="generator" content="Dolibarr 24.0.4"></head></html>'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = DolibarrLdapAuthComplianceAuditPlugin("erp.example.com", {"port": 443}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "24.0.4"
    assert res["fixed_version"] == "24.0.5"
