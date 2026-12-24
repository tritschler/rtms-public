from unittest.mock import MagicMock, patch

from plugins.forgejo.forgejo_cve_2026_159194_audit import (
    ForgejoWorkflowAuditPlugin,
    evaluate_forgejo_version,
    parse_forgejo_version,
)


def test_parse_forgejo_version():
    assert parse_forgejo_version("15.0.14") == (15, 0, 14)
    assert parse_forgejo_version("v17.0.4") == (17, 0, 4)
    assert parse_forgejo_version('{"version":"15.0.15+gitea-1.22.0"}') == (15, 0, 15)
    assert parse_forgejo_version("image: codeberg.org/forgejo/forgejo:17.0.5") == (17, 0, 5)
    assert parse_forgejo_version("") is None


def test_evaluate_forgejo_version():
    assert evaluate_forgejo_version(14, 2, 0)[0] is True
    assert evaluate_forgejo_version(15, 0, 14)[0] is True
    assert evaluate_forgejo_version(15, 0, 15)[0] is False
    assert evaluate_forgejo_version(16, 0, 0)[0] is True
    assert evaluate_forgejo_version(17, 0, 4)[0] is True
    assert evaluate_forgejo_version(17, 0, 5)[0] is False


def test_forgejo_run_audit_and_local_scan(tmp_path):
    res_vuln = ForgejoWorkflowAuditPlugin("forgejo.example.local", {"version": "15.0.14"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-159194"]
    assert res_vuln["cvss"] == 9.9
    assert res_vuln["fixed_version"] == "15.0.15"

    res_ok = ForgejoWorkflowAuditPlugin("forgejo.example.local", {"version": "17.0.5"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "VERSION").write_text("17.0.4\n", encoding="utf-8")
    (tmp_path / "app.ini").write_text("[actions]\nENABLED = true\n", encoding="utf-8")
    res_dir = ForgejoWorkflowAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "17.0.4"
    assert res_dir["fixed_version"] == "17.0.5"
    assert res_dir["config_indicators"]["actions_enabled"] == "true"


def test_forgejo_http_probe_mocked():
    mock_html = MagicMock()
    mock_html.headers = {}
    mock_html.read.return_value = b"<html><footer>Powered by Forgejo Version: 15.0.12</footer></html>"
    mock_html.__enter__.return_value = mock_html

    with patch("urllib.request.urlopen", return_value=mock_html):
        res = ForgejoWorkflowAuditPlugin("https://forgejo.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "15.0.12"
    assert res["fixed_version"] == "15.0.15"
