from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_vikappointments.wp_vikappointments_cve_2026_125284_audit import (
    WPVikAppointmentsAuditPlugin,
    is_wp_vikappointments_vulnerable,
    parse_wp_vikappointments_version,
)


def test_parse_wp_vikappointments_version():
    assert parse_wp_vikappointments_version("Stable tag: 1.2.23") == (1, 2, 23)
    assert parse_wp_vikappointments_version(
        '<link href="/wp-content/plugins/vikappointments/site/assets/css/vikappointments.css?ver=1.2.24">'
    ) == (1, 2, 24)
    assert parse_wp_vikappointments_version("") is None


def test_is_wp_vikappointments_vulnerable():
    assert is_wp_vikappointments_vulnerable((1, 2, 23)) == (True, "1.2.24")
    assert is_wp_vikappointments_vulnerable((1, 2, 24))[0] is False


def test_wp_vikappointments_run_audit_and_local_scan(tmp_path):
    res_v = WPVikAppointmentsAuditPlugin("https://wp.example.local", {"version": "1.2.23"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-125284"]
    assert res_v["cvss"] == 9.8

    res_ok = WPVikAppointmentsAuditPlugin("https://wp.example.local", {"version": "1.2.24"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "vikappointments"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== VikAppointments ===\nStable tag: 1.2.20\n", encoding="utf-8")
    res_dir = WPVikAppointmentsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.2.20"


def test_wp_vikappointments_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== VikAppointments ===\nStable tag: 1.2.23\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPVikAppointmentsAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "1.2.23"
