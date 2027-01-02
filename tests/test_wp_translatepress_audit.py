from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_translatepress.wp_translatepress_cve_2026_156503_audit import (
    WPTranslatePressAuditPlugin,
    is_wp_translatepress_vulnerable,
    parse_wp_translatepress_version,
)


def test_parse_wp_translatepress_version():
    assert parse_wp_translatepress_version("Stable tag: 3.4.3") == (3, 4, 3)
    assert parse_wp_translatepress_version(
        '<script src="/wp-content/plugins/translatepress-multilingual/assets/js/trp.js?ver=3.4.4"></script>'
    ) == (3, 4, 4)
    assert parse_wp_translatepress_version(
        '{"name": "translatepress-multilingual", "version": "3.4.1"}'
    ) == (3, 4, 1)
    assert parse_wp_translatepress_version("") is None


def test_is_wp_translatepress_vulnerable():
    assert is_wp_translatepress_vulnerable((3, 4, 3)) == (True, "3.4.4")
    assert is_wp_translatepress_vulnerable((3, 4, 4))[0] is False


def test_wp_translatepress_run_audit_and_local_scan(tmp_path):
    res_v = WPTranslatePressAuditPlugin(
        "https://wp.example.local", {"version": "3.4.3"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-156503"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "3.4.4"

    res_ok = WPTranslatePressAuditPlugin(
        "https://wp.example.local", {"version": "3.4.4"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "translatepress-multilingual"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text(
        "=== TranslatePress ===\nStable tag: 3.4.2\n", encoding="utf-8"
    )
    res_dir = WPTranslatePressAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.4.2"


def test_wp_translatepress_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== TranslatePress ===\nStable tag: 3.4.3\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPTranslatePressAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.4.3"
