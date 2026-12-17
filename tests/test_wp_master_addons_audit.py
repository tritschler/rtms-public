from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_master_addons.wp_master_addons_cve_2026_150559_audit import (
    WPMasterAddonsAuditPlugin,
    is_wp_master_addons_vulnerable,
    parse_wp_master_addons_version,
)


def test_parse_wp_master_addons_version():
    assert parse_wp_master_addons_version("Stable tag: 3.2.8") == (3, 2, 8)
    assert parse_wp_master_addons_version(
        '<script src="/wp-content/plugins/master-addons/assets/js/main.js?ver=3.2.9"></script>'
    ) == (3, 2, 9)
    assert parse_wp_master_addons_version("") is None


def test_is_wp_master_addons_vulnerable():
    assert is_wp_master_addons_vulnerable((3, 2, 8)) == (True, "3.2.9")
    assert is_wp_master_addons_vulnerable((3, 2, 9))[0] is False


def test_wp_master_addons_run_audit_and_local_scan(tmp_path):
    res_v = WPMasterAddonsAuditPlugin("https://wp.example.local", {"version": "3.2.8"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-150559"]
    assert res_v["cvss"] == 9.9

    res_ok = WPMasterAddonsAuditPlugin("https://wp.example.local", {"version": "3.2.9"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "master-addons"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text("=== Master Addons ===\nStable tag: 3.2.5\n", encoding="utf-8")
    res_dir = WPMasterAddonsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.2.5"


def test_wp_master_addons_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== Master Addons for Elementor ===\nStable tag: 3.2.8\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPMasterAddonsAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.2.8"
