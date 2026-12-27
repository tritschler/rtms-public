from unittest.mock import MagicMock, patch

from plugins.xmlseclibs.xmlseclibs_cve_2026_160417_audit import (
    XmlseclibsAuditPlugin,
    evaluate_xmlseclibs_version,
    parse_xmlseclibs_version,
)


def test_parse_xmlseclibs_version():
    assert parse_xmlseclibs_version("3.2.0") == (3, 2, 0, ())
    assert parse_xmlseclibs_version("v5.0.2") == (5, 0, 2, ())
    assert parse_xmlseclibs_version("pkg:composer/robrichards/xmlseclibs@4.1.0") == (4, 1, 0, ())
    assert (
        parse_xmlseclibs_version('{"packages": [{"name": "robrichards/xmlseclibs", "version": "3.1.1"}]}')
        == (3, 1, 1, ())
    )
    assert parse_xmlseclibs_version("") is None


def test_evaluate_xmlseclibs_version():
    assert evaluate_xmlseclibs_version((3, 2, 0, ()))[0] is True
    assert evaluate_xmlseclibs_version((3, 2, 1, ("rc", 1)))[0] is True
    assert evaluate_xmlseclibs_version((3, 2, 1, ()))[0] is False
    assert evaluate_xmlseclibs_version((3, 3, 0, ()))[0] is False
    assert evaluate_xmlseclibs_version((4, 0, 0, ()))[0] is True
    assert evaluate_xmlseclibs_version((5, 0, 2, ()))[0] is True
    assert evaluate_xmlseclibs_version((5, 0, 3, ("alpha", 1)))[0] is True
    assert evaluate_xmlseclibs_version((5, 0, 3, ()))[0] is False
    assert evaluate_xmlseclibs_version((5, 1, 0, ()))[0] is False


def test_xmlseclibs_run_audit_and_local_scan(tmp_path):
    res_vuln = XmlseclibsAuditPlugin("sso.example.local", {"version": "5.0.2"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160417"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "5.0.3"

    res_ok = XmlseclibsAuditPlugin("sso.example.local", {"version": "3.2.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "composer.lock").write_text(
        '{"packages": [{"name": "simplesamlphp/saml2", "version": "4.6.0"}, {"name": "robrichards/xmlseclibs", "version": "v3.1.1"}]}',
        encoding="utf-8",
    )
    res_dir = XmlseclibsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.1.1"
    assert res_dir["fixed_version"] == "3.2.1"
    assert res_dir["config_indicators"]["saml_stack_detected"] == "true"


def test_xmlseclibs_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = (
        b'{"components": [{"name": "robrichards/xmlseclibs", "purl": "pkg:composer/robrichards/xmlseclibs@4.2.0"}]}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = XmlseclibsAuditPlugin("https://sso.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.2.0"
    assert res["fixed_version"] == "5.0.3"
