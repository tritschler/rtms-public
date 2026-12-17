from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_rsvpmaker.wp_rsvpmaker_cve_2026_110683_audit import (
    WPRSVPMakerAuditPlugin,
    is_wp_rsvpmaker_vulnerable,
    parse_wp_rsvpmaker_version,
)


def test_parse_wp_rsvpmaker_version():
    assert parse_wp_rsvpmaker_version("Stable tag: 12.3.7") == (12, 3, 7)
    assert parse_wp_rsvpmaker_version(
        '<script src="/wp-content/plugins/rsvpmaker/rsvpmaker.js?ver=12.3.8"></script>'
    ) == (12, 3, 8)
    assert parse_wp_rsvpmaker_version("") is None


def test_is_wp_rsvpmaker_vulnerable():
    assert is_wp_rsvpmaker_vulnerable((12, 3, 7)) == (True, "12.3.8")
    assert is_wp_rsvpmaker_vulnerable((12, 3, 8))[0] is False


def test_wp_rsvpmaker_run_audit_and_local_scan(tmp_path):
    res_v = WPRSVPMakerAuditPlugin("https://wp.example.local", {"version": "12.3.7"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-110683"]
    assert res_v["cvss"] == 9.8

    res_ok = WPRSVPMakerAuditPlugin("https://wp.example.local", {"version": "12.3.8"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "rsvpmaker"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== RSVPMaker ===\nStable tag: 12.3.5\n", encoding="utf-8")
    res_dir = WPRSVPMakerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "12.3.5"


def test_wp_rsvpmaker_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== RSVPMaker ===\nStable tag: 12.3.7\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPRSVPMakerAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "12.3.7"
