from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_contest_gallery.wp_contest_gallery_cve_2026_160013_audit import (
    WPContestGalleryAuditPlugin,
    is_wp_contest_gallery_vulnerable,
    parse_wp_contest_gallery_version,
)


def test_parse_wp_contest_gallery_version():
    assert parse_wp_contest_gallery_version("Stable tag: 35.0.2") == (35, 0, 2)
    assert parse_wp_contest_gallery_version(
        '<script src="/wp-content/plugins/contest-gallery/v10/v10-js/gallery.js?ver=35.0.3"></script>'
    ) == (35, 0, 3)
    assert parse_wp_contest_gallery_version(
        '{"name": "contest-gallery", "version": "35.0.1"}'
    ) == (35, 0, 1)
    assert parse_wp_contest_gallery_version("") is None


def test_is_wp_contest_gallery_vulnerable():
    assert is_wp_contest_gallery_vulnerable((35, 0, 2)) == (True, "35.0.3")
    assert is_wp_contest_gallery_vulnerable((35, 0, 3))[0] is False


def test_wp_contest_gallery_run_audit_and_local_scan(tmp_path):
    res_v = WPContestGalleryAuditPlugin(
        "https://wp.example.local", {"version": "35.0.2"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-160013"]
    assert res_v["cvss"] == 9.9
    assert res_v["fixed_version"] == "35.0.3"

    res_ok = WPContestGalleryAuditPlugin(
        "https://wp.example.local", {"version": "35.0.3"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "contest-gallery"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text(
        "=== Contest Gallery ===\nStable tag: 34.9.0\n", encoding="utf-8"
    )
    res_dir = WPContestGalleryAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "34.9.0"


def test_wp_contest_gallery_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== Contest Gallery ===\nStable tag: 35.0.2\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPContestGalleryAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "35.0.2"
