from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_steam_auth.wp_steam_auth_cve_2026_133427_audit import (
    WPSteamAuthAuditPlugin,
    is_wp_steam_auth_vulnerable,
    parse_wp_steam_auth_version,
)


def test_parse_wp_steam_auth_version():
    assert parse_wp_steam_auth_version("Stable tag: 0.6.4") == (0, 6, 4)
    assert parse_wp_steam_auth_version(
        '<script src="/wp-content/plugins/wp-steam-auth/js/auth.js?ver=0.6.5"></script>'
    ) == (0, 6, 5)
    assert parse_wp_steam_auth_version("") is None


def test_is_wp_steam_auth_vulnerable():
    assert is_wp_steam_auth_vulnerable((0, 6, 4)) == (True, "0.6.5")
    assert is_wp_steam_auth_vulnerable((0, 6, 5))[0] is False


def test_wp_steam_auth_run_audit_and_local_scan(tmp_path):
    res_v = WPSteamAuthAuditPlugin("https://wp.example.local", {"version": "0.6.4"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-133427"]
    assert res_v["cvss"] == 9.8

    res_ok = WPSteamAuthAuditPlugin("https://wp.example.local", {"version": "0.6.5"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "wp-steam-auth"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== WP Steam Auth ===\nStable tag: 0.6.2\n", encoding="utf-8")
    res_dir = WPSteamAuthAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "0.6.2"


def test_wp_steam_auth_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== WP Steam Auth ===\nStable tag: 0.6.4\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPSteamAuthAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "0.6.4"
