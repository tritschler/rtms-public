from unittest.mock import MagicMock, patch

from plugins.onlyoffice_workspace.onlyoffice_workspace_cve_2026_142118_audit import (
    OnlyOfficeWorkspaceAuditPlugin,
    is_onlyoffice_version_vulnerable,
    parse_onlyoffice_version,
)


def test_parse_onlyoffice_version():
    assert parse_onlyoffice_version("12.8.0") == (12, 8, 0)
    assert parse_onlyoffice_version("12.7.1.1942") == (12, 7, 1)
    assert parse_onlyoffice_version("ONLYOFFICE Workspace 12.8") == (12, 8, 0)
    assert parse_onlyoffice_version('{"response":{"communityServer":"12.8.0.1942"}}') == (12, 8, 0)
    assert parse_onlyoffice_version("X-OnlyOffice-Version: 12.8.1") == (12, 8, 1)
    assert parse_onlyoffice_version("") is None


def test_is_onlyoffice_version_vulnerable():
    assert is_onlyoffice_version_vulnerable((12, 0, 0))[0] is True
    assert is_onlyoffice_version_vulnerable((12, 8, 0))[0] is True
    assert is_onlyoffice_version_vulnerable((12, 8, 1))[0] is False
    assert is_onlyoffice_version_vulnerable((13, 0, 0))[0] is False


def test_onlyoffice_run_audit_supplied_version():
    res_vuln = OnlyOfficeWorkspaceAuditPlugin(
        "https://workspace.example.local", {"onlyoffice_version": "12.8.0"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-142118", "CVE-2026-142119"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["detected_version"] == "12.8.0"
    assert res_vuln["fixed_version"] == "12.8.1"

    res_ok = OnlyOfficeWorkspaceAuditPlugin(
        "https://workspace.example.local", {"onlyoffice_version": "12.8.1"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = OnlyOfficeWorkspaceAuditPlugin(
        "https://workspace.example.local", {"onlyoffice_version": "bad"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_onlyoffice_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Content-Type", "application/json")]
    mock_resp.read.return_value = b'{"response":{"communityServer":"12.8.0.1942"}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OnlyOfficeWorkspaceAuditPlugin("https://workspace.example.local").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "12.8.0"
