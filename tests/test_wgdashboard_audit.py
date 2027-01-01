from unittest.mock import MagicMock, patch

from plugins.wgdashboard.wgdashboard_cve_2026_163768_audit import (
    WGDashboardComplianceAuditPlugin,
    evaluate_wgdashboard_version,
    parse_wgdashboard_version,
)


def test_parse_wgdashboard_version():
    assert parse_wgdashboard_version("4.3.4") == (4, 3, 4)
    assert parse_wgdashboard_version("v4.3.5") == (4, 3, 5)
    assert parse_wgdashboard_version("WGDashboard v4.3.2") == (4, 3, 2)
    assert parse_wgdashboard_version('{"status": true, "data": "4.3.4"}') == (4, 3, 4)
    assert parse_wgdashboard_version("donaldzou/wgdashboard:v4.3.1") == (4, 3, 1)
    assert parse_wgdashboard_version("") is None


def test_evaluate_wgdashboard_version():
    assert evaluate_wgdashboard_version(4, 2, 9)[0] is False
    assert evaluate_wgdashboard_version(4, 3, 0)[0] is True
    assert evaluate_wgdashboard_version(4, 3, 4)[0] is True
    assert evaluate_wgdashboard_version(4, 3, 5)[0] is False


def test_wgdashboard_run_audit_and_local_scan(tmp_path):
    res_vuln = WGDashboardComplianceAuditPlugin(
        "wg.example.com", {"version": "4.3.4"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-163768"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "4.3.5"

    res_ok = WGDashboardComplianceAuditPlugin(
        "wg.example.com", {"version": "4.3.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  wgdashboard:\n    image: donaldzou/wgdashboard:v4.3.3\n"
        "    environment:\n      - CLIENT_ENABLE=true\n",
        encoding="utf-8",
    )
    res_dir = WGDashboardComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "4.3.3"
    assert res_dir["config_indicators"]["wgdashboard_detected"] == "true"


def test_wgdashboard_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"status": true, "data": "4.3.4"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WGDashboardComplianceAuditPlugin("wg.example.com", {"port": 10086}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.3.4"
    assert res["fixed_version"] == "4.3.5"
