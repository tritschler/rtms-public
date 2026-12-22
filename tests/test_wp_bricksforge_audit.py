from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_bricksforge.wp_bricksforge_cve_2026_147724_audit import (
    WPBricksforgeAuditPlugin,
    is_wp_bricksforge_vulnerable,
    parse_wp_bricksforge_version,
)


def test_parse_wp_bricksforge_version():
    assert parse_wp_bricksforge_version("Stable tag: 4.1.0") == (4, 1, 0)
    assert parse_wp_bricksforge_version(
        '<script src="/wp-content/plugins/bricksforge/assets/js/app.js?ver=4.1.1"></script>'
    ) == (4, 1, 1)
    assert parse_wp_bricksforge_version('{"name": "bricksforge", "version": "4.0.8"}') == (4, 0, 8)
    assert parse_wp_bricksforge_version("") is None


def test_is_wp_bricksforge_vulnerable():
    assert is_wp_bricksforge_vulnerable((4, 1, 0)) == (True, "4.1.1")
    assert is_wp_bricksforge_vulnerable((4, 1, 1))[0] is False


def test_wp_bricksforge_run_audit_and_local_scan(tmp_path):
    res_v = WPBricksforgeAuditPlugin("https://wp.example.local", {"version": "4.1.0"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-147724"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "4.1.1"

    res_ok = WPBricksforgeAuditPlugin("https://wp.example.local", {"version": "4.1.1"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "bricksforge"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== Bricksforge ===\nStable tag: 4.0.5\n", encoding="utf-8")
    res_dir = WPBricksforgeAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "4.0.5"


def test_wp_bricksforge_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== Bricksforge ===\nStable tag: 4.1.0\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPBricksforgeAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.1.0"
