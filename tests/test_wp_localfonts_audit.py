from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_localfonts.wp_localfonts_cve_2026_141463_audit import (
    WPLocalFontsAuditPlugin,
    is_wp_localfonts_vulnerable,
    parse_wp_localfonts_version,
)


def test_parse_wp_localfonts_version():
    assert parse_wp_localfonts_version("Stable tag: 2.0.1") == (2, 0, 1)
    assert parse_wp_localfonts_version(
        '<link href="/wp-content/plugins/localfonts/assets/style.css?ver=2.0.2">'
    ) == (2, 0, 2)
    assert parse_wp_localfonts_version("") is None


def test_is_wp_localfonts_vulnerable():
    assert is_wp_localfonts_vulnerable((2, 0, 1)) == (True, "2.0.2")
    assert is_wp_localfonts_vulnerable((2, 0, 2))[0] is False


def test_wp_localfonts_run_audit_and_local_scan(tmp_path):
    res_v = WPLocalFontsAuditPlugin("https://wp.example.local", {"version": "2.0.1"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-141463"]
    assert res_v["cvss"] == 9.8

    res_ok = WPLocalFontsAuditPlugin("https://wp.example.local", {"version": "2.0.2"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "localfonts"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== LocalFonts ===\nStable tag: 2.0.0\n", encoding="utf-8")
    res_dir = WPLocalFontsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2.0.0"


def test_wp_localfonts_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== LocalFonts ===\nStable tag: 2.0.1\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPLocalFontsAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2.0.1"
