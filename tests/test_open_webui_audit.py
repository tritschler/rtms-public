from unittest.mock import MagicMock, patch

from plugins.open_webui.open_webui_cve_2026_154786_audit import (
    OpenWebUIAuditPlugin,
    evaluate_open_webui_version,
    parse_open_webui_version,
)


def test_parse_open_webui_version():
    assert parse_open_webui_version("0.13.4") == (0, 13, 4)
    assert parse_open_webui_version("v0.13.5") == (0, 13, 5)
    assert parse_open_webui_version('{"version":"0.13.2"}') == (0, 13, 2)
    assert parse_open_webui_version("image: ghcr.io/open-webui/open-webui:0.13.1") == (0, 13, 1)
    assert parse_open_webui_version("") is None


def test_evaluate_open_webui_version():
    assert evaluate_open_webui_version(0, 12, 9)[0] is False
    assert evaluate_open_webui_version(0, 13, 0)[0] is True
    assert evaluate_open_webui_version(0, 13, 4)[0] is True
    assert evaluate_open_webui_version(0, 13, 5)[0] is False
    assert evaluate_open_webui_version(0, 14, 0)[0] is False


def test_open_webui_run_audit_and_local_scan(tmp_path):
    res_vuln = OpenWebUIAuditPlugin("openwebui.example.local", {"version": "0.13.4"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-154786"]
    assert res_vuln["cvss"] == 9.6
    assert res_vuln["fixed_version"] == "0.13.5"

    res_ok = OpenWebUIAuditPlugin("openwebui.example.local", {"version": "0.13.5"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "VERSION").write_text("0.13.2\n", encoding="utf-8")
    (tmp_path / ".env").write_text("ENABLE_TOOL_SERVERS=true\n", encoding="utf-8")
    res_dir = OpenWebUIAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "0.13.2"
    assert res_dir["config_indicators"]["enable_tool_servers"] == "true"


def test_open_webui_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = b'{"name":"Open WebUI","version":"0.13.3","default_models":""}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OpenWebUIAuditPlugin("http://openwebui.example.local:8080").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "0.13.3"
    assert res["fixed_version"] == "0.13.5"
