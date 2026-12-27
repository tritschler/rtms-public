from unittest.mock import MagicMock, patch

from plugins.mysqlconnector.mysqlconnector_cve_2026_160212_audit import (
    MySqlConnectorAuditPlugin,
    evaluate_mysqlconnector_version,
    parse_mysqlconnector_version,
)


def test_parse_mysqlconnector_version():
    assert parse_mysqlconnector_version("2.4.0") == (2, 4, 0, ())
    assert parse_mysqlconnector_version("v3.0.1") == (3, 0, 1, ())
    assert (
        parse_mysqlconnector_version('<PackageReference Include="MySqlConnector" Version="2.5.0" />')
        == (2, 5, 0, ())
    )
    assert parse_mysqlconnector_version("pkg:nuget/MySqlConnector@2.4.1") == (2, 4, 1, ())
    assert parse_mysqlconnector_version("") is None


def test_evaluate_mysqlconnector_version():
    assert evaluate_mysqlconnector_version((2, 3, 7, ()))[0] is False
    assert evaluate_mysqlconnector_version((2, 4, 0, ()))[0] is True
    assert evaluate_mysqlconnector_version((3, 0, 1, ()))[0] is True
    assert evaluate_mysqlconnector_version((3, 1, 0, ("rc", 1)))[0] is True
    assert evaluate_mysqlconnector_version((3, 1, 0, ()))[0] is False
    assert evaluate_mysqlconnector_version((3, 2, 0, ()))[0] is False


def test_mysqlconnector_run_audit_and_local_scan(tmp_path):
    res_vuln = MySqlConnectorAuditPlugin("api.example.local", {"version": "2.4.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160212"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "3.1.0"

    res_ok = MySqlConnectorAuditPlugin("api.example.local", {"version": "3.1.0"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="MySqlConnector" Version="2.4.1" /></ItemGroup></Project>',
        encoding="utf-8",
    )
    (tmp_path / "appsettings.json").write_text(
        '{"ConnectionStrings": {"Default": "Server=db.internal;Database=app;SslMode=VerifyFull;"}}',
        encoding="utf-8",
    )
    res_dir = MySqlConnectorAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2.4.1"
    assert res_dir["fixed_version"] == "3.1.0"
    assert res_dir["config_indicators"]["ssl_mode_verify_detected"] == "true"


def test_mysqlconnector_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = (
        b'{"components": [{"name": "MySqlConnector", "purl": "pkg:nuget/MySqlConnector@3.0.0"}]}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MySqlConnectorAuditPlugin("https://api.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.0.0"
    assert res["fixed_version"] == "3.1.0"
