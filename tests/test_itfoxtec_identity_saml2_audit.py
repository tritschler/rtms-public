from unittest.mock import MagicMock, patch

from plugins.itfoxtec_identity_saml2.itfoxtec_identity_saml2_cve_2026_160694_audit import (
    ITfoxtecIdentitySaml2AuditPlugin,
    evaluate_itfoxtec_saml2_version,
    parse_itfoxtec_saml2_version,
)


def test_parse_itfoxtec_saml2_version():
    assert parse_itfoxtec_saml2_version("4.23.0") == (4, 23, 0, ())
    assert parse_itfoxtec_saml2_version("v4.23.1") == (4, 23, 1, ())
    assert (
        parse_itfoxtec_saml2_version(
            '<PackageReference Include="ITfoxtec.Identity.Saml2.MvcCore" Version="4.22.0" />'
        )
        == (4, 22, 0, ())
    )
    assert (
        parse_itfoxtec_saml2_version("pkg:nuget/ITfoxtec.Identity.Saml2@4.23.0")
        == (4, 23, 0, ())
    )
    assert parse_itfoxtec_saml2_version("") is None


def test_evaluate_itfoxtec_saml2_version():
    assert evaluate_itfoxtec_saml2_version((4, 11, 0, ()))[0] is True
    assert evaluate_itfoxtec_saml2_version((4, 23, 0, ()))[0] is True
    assert evaluate_itfoxtec_saml2_version((4, 23, 1, ("rc", 1)))[0] is True
    assert evaluate_itfoxtec_saml2_version((4, 23, 1, ()))[0] is False
    assert evaluate_itfoxtec_saml2_version((4, 24, 0, ()))[0] is False


def test_itfoxtec_saml2_run_audit_and_local_scan(tmp_path):
    res_vuln = ITfoxtecIdentitySaml2AuditPlugin(
        "sso.example.local", {"version": "4.23.0"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160694"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "4.23.1"

    res_ok = ITfoxtecIdentitySaml2AuditPlugin(
        "sso.example.local", {"version": "4.23.1"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "App.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="ITfoxtec.Identity.Saml2.MvcCore" Version="4.22.0" /></ItemGroup></Project>',
        encoding="utf-8",
    )
    res_dir = ITfoxtecIdentitySaml2AuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "4.22.0"
    assert res_dir["config_indicators"]["itfoxtec_mvccore_detected"] == "true"


def test_itfoxtec_saml2_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = (
        b'{"components": [{"name": "ITfoxtec.Identity.Saml2.MvcCore", "version": "4.23.0"}]}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ITfoxtecIdentitySaml2AuditPlugin("https://sso.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.23.0"
    assert res["fixed_version"] == "4.23.1"
