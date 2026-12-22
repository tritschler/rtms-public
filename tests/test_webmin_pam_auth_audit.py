from unittest.mock import MagicMock, patch

from plugins.webmin_pam_auth.webmin_pam_auth_cve_2026_156569_audit import (
    WebminPamAuthAuditPlugin,
    evaluate_webmin_version,
    parse_webmin_version,
)


def test_parse_webmin_version():
    assert parse_webmin_version("2.680") == (2, 680, 0)
    assert parse_webmin_version("MiniServ/2.680") == (2, 680, 0)
    assert parse_webmin_version("Webmin 2.681") == (2, 681, 0)
    assert parse_webmin_version('{"webmin_version": "2.671"}') == (2, 671, 0)
    assert parse_webmin_version("") is None


def test_evaluate_webmin_version():
    assert evaluate_webmin_version(2, 680, 0)[0] is True
    assert evaluate_webmin_version(2, 671, 0)[0] is True
    assert evaluate_webmin_version(2, 681, 0)[0] is False
    assert evaluate_webmin_version(2, 690, 0)[0] is False


def test_webmin_run_audit_and_local_scan(tmp_path):
    res_vuln = WebminPamAuthAuditPlugin("webmin.example.local", {"version": "2.680"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-156569"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "2.681"

    res_ok = WebminPamAuthAuditPlugin("webmin.example.local", {"version": "2.681"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "version").write_text("2.680\n", encoding="utf-8")
    (tmp_path / "miniserv.conf").write_text("port=10000\npam_conv=1\npamany=admin\n", encoding="utf-8")
    res_dir = WebminPamAuthAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2.680"
    assert res_dir["config_indicators"]["pam_conv"] == "enabled"
    assert res_dir["config_indicators"]["pamany"] == "configured"


def test_webmin_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "MiniServ/2.680"}
    mock_resp.read.return_value = b"<html><title>Login to Webmin</title></html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WebminPamAuthAuditPlugin("https://webmin.example.local:10000").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2.680"
    assert res["fixed_version"] == "2.681"
