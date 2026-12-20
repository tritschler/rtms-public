import json
from unittest.mock import MagicMock, patch

from plugins.snipe_it_auth_bypass.snipe_it_auth_bypass_cve_2026_156125_audit import (
    SnipeItAuthBypassAuditPlugin,
    evaluate_snipe_it_version,
    parse_snipe_it_version,
)


def test_parse_snipe_it_version():
    assert parse_snipe_it_version("8.8.0") == (8, 8, 0)
    assert parse_snipe_it_version("v8.7.5-pre") == (8, 7, 5)
    assert parse_snipe_it_version("Snipe-IT version v8.8.0 - build 16000") == (8, 8, 0)
    assert parse_snipe_it_version('{"version": "8.8.1"}') == (8, 8, 1)
    assert parse_snipe_it_version("") is None


def test_evaluate_snipe_it_version():
    assert evaluate_snipe_it_version(8, 8, 0)[0] is True
    assert evaluate_snipe_it_version(8, 7, 2)[0] is True
    assert evaluate_snipe_it_version(8, 8, 1)[0] is False
    assert evaluate_snipe_it_version(8, 9, 0)[0] is False


def test_snipe_it_run_audit_and_local_scan(tmp_path):
    res_vuln = SnipeItAuthBypassAuditPlugin("assets.example.local", {"version": "8.8.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert "CVE-2026-156125" in res_vuln["cve"]
    assert "CVE-2026-156144" in res_vuln["cve"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "8.8.1"

    res_ok = SnipeItAuthBypassAuditPlugin("assets.example.local", {"version": "8.8.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "version.json").write_text(json.dumps({"version": "8.8.0"}), encoding="utf-8")
    (tmp_path / "inventory.yml").write_text("login_remote_user_header_name: HTTP_X_REMOTE_USER\n", encoding="utf-8")
    res_dir = SnipeItAuthBypassAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "8.8.0"
    assert res_dir["config_indicators"]["remote_user_http_prefix"] == "detected"


def test_snipe_it_http_probe_mocked():
    html = b"<html><footer>Snipe-IT version v8.8.0 - build 16000</footer></html>"
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "nginx"}
    mock_resp.read.return_value = html
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = SnipeItAuthBypassAuditPlugin("https://assets.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "8.8.0"
    assert res["fixed_version"] == "8.8.1"
