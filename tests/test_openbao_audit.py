from unittest.mock import MagicMock, patch

from plugins.openbao.openbao_cve_2026_104088_audit import (
    OpenBaoAuditPlugin,
    is_openbao_version_vulnerable,
    parse_openbao_version,
)


def test_parse_openbao_version():
    assert parse_openbao_version("2.6.1") == (2, 6, 1)
    assert parse_openbao_version("v2.6.2") == (2, 6, 2)
    assert parse_openbao_version("OpenBao v2.5.0") == (2, 5, 0)
    assert parse_openbao_version('{"initialized":true,"sealed":false,"version":"2.6.1"}') == (2, 6, 1)
    assert parse_openbao_version("") is None


def test_is_openbao_version_vulnerable():
    assert is_openbao_version_vulnerable((2, 4, 0))[0] is True
    assert is_openbao_version_vulnerable((2, 6, 1))[0] is True
    assert is_openbao_version_vulnerable((2, 6, 2))[0] is False
    assert is_openbao_version_vulnerable((2, 7, 0))[0] is False


def test_openbao_run_audit_supplied_version():
    res_vuln = OpenBaoAuditPlugin(
        "https://openbao.example.local:8200", {"openbao_version": "2.6.1"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-104088"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["detected_version"] == "2.6.1"
    assert res_vuln["fixed_version"] == "2.6.2"

    res_ok = OpenBaoAuditPlugin(
        "https://openbao.example.local:8200", {"openbao_version": "2.6.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = OpenBaoAuditPlugin(
        "https://openbao.example.local:8200", {"openbao_version": "invalid"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_openbao_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Content-Type", "application/json")]
    mock_resp.read.return_value = (
        b'{"initialized":true,"sealed":false,"standby":false,"version":"2.6.0"}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OpenBaoAuditPlugin("https://openbao.example.local:8200").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "2.6.0"
