from unittest.mock import MagicMock, patch

from plugins.librechat.librechat_cve_2026_162891_audit import (
    LibreChatComplianceAuditPlugin,
    evaluate_librechat_version,
    parse_librechat_version,
)


def test_parse_librechat_version():
    assert parse_librechat_version("0.8.9") == (0, 8, 9)
    assert parse_librechat_version("v0.9.0") == (0, 9, 0)
    assert parse_librechat_version("ghcr.io/danny-avila/librechat:v0.8.7") == (0, 8, 7)
    assert (
        parse_librechat_version('{"appTitle": "LibreChat", "version": "0.8.5"}')
        == (0, 8, 5)
    )
    assert parse_librechat_version("") is None


def test_evaluate_librechat_version():
    assert evaluate_librechat_version(0, 8, 9)[0] is True
    assert evaluate_librechat_version(0, 9, 0)[0] is False
    assert evaluate_librechat_version(1, 0, 0)[0] is False


def test_librechat_run_audit_and_local_scan(tmp_path):
    res_vuln = LibreChatComplianceAuditPlugin("chat.example.com", {"version": "0.8.9"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-162891"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "0.9.0"

    res_ok = LibreChatComplianceAuditPlugin("chat.example.com", {"version": "0.9.0"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "package.json").write_text(
        '{"name": "LibreChat", "version": "0.8.8"}',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "OPENID_CLIENT_ID=example-client\n",
        encoding="utf-8",
    )
    res_dir = LibreChatComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "0.8.8"
    assert res_dir["config_indicators"]["openid_oauth_configured"] == "true"


def test_librechat_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = (
        b'{"appTitle": "LibreChat", "version": "0.8.9", "discordLoginEnabled": true}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = LibreChatComplianceAuditPlugin("chat.example.com", {"port": 3080}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "0.8.9"
    assert res["fixed_version"] == "0.9.0"
    assert res["config_indicators"]["discord_oauth_configured"] == "true"
