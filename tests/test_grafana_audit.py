from unittest.mock import MagicMock, patch

from plugins.grafana.grafana_cve_2026_142621_audit import (
    GrafanaSqlExpressionsAuditPlugin,
    evaluate_grafana_version,
    parse_grafana_version,
)


def test_parse_grafana_version():
    assert parse_grafana_version("13.1.10") == (13, 1, 10)
    assert parse_grafana_version("v12.4.17") == (12, 4, 17)
    assert parse_grafana_version('{"commit":"abc","database":"ok","version":"13.2.8"}') == (13, 2, 8)
    assert parse_grafana_version("image: grafana/grafana:13.4.0") == (13, 4, 0)
    assert parse_grafana_version("") is None


def test_evaluate_grafana_version():
    assert evaluate_grafana_version(11, 6, 0)[0] is False
    assert evaluate_grafana_version(12, 4, 17)[0] is True
    assert evaluate_grafana_version(12, 4, 18)[0] is False
    assert evaluate_grafana_version(13, 0, 15)[0] is True
    assert evaluate_grafana_version(13, 0, 16)[0] is False
    assert evaluate_grafana_version(13, 1, 12)[0] is True
    assert evaluate_grafana_version(13, 1, 13)[0] is False
    assert evaluate_grafana_version(13, 2, 8)[0] is True
    assert evaluate_grafana_version(13, 2, 9)[0] is False
    assert evaluate_grafana_version(13, 3, 3)[0] is True
    assert evaluate_grafana_version(13, 3, 4)[0] is False
    assert evaluate_grafana_version(13, 4, 0)[0] is True
    assert evaluate_grafana_version(13, 4, 1)[0] is False


def test_grafana_run_audit_and_local_scan(tmp_path):
    res_vuln = GrafanaSqlExpressionsAuditPlugin("grafana.example.local", {"version": "13.1.10"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-142621"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["fixed_version"] == "13.1.13"

    res_ok = GrafanaSqlExpressionsAuditPlugin("grafana.example.local", {"version": "13.4.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "VERSION").write_text("12.4.17\n", encoding="utf-8")
    (tmp_path / "grafana.ini").write_text(
        "[feature_toggles]\nenable = sqlExpressions\n[auth.anonymous]\nenabled = true\n",
        encoding="utf-8",
    )
    res_dir = GrafanaSqlExpressionsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "12.4.17"
    assert res_dir["fixed_version"] == "12.4.18"
    assert res_dir["config_indicators"]["sqlExpressions"] == "sqlExpressions"
    assert res_dir["config_indicators"]["anonymous_auth"] == "enabled"


def test_grafana_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = b'{"commit":"123456","database":"ok","version":"13.3.2"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = GrafanaSqlExpressionsAuditPlugin("https://grafana.example.local:3000").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "13.3.2"
    assert res["fixed_version"] == "13.3.4"
