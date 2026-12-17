from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_gravityforms_rce.wp_gravityforms_rce_cve_2026_121566_audit import (
    WPGravityFormsRCEAuditPlugin,
    is_wp_gravityforms_rce_vulnerable,
    parse_wp_gravityforms_rce_version,
)


def test_parse_wp_gravityforms_rce_version():
    assert parse_wp_gravityforms_rce_version("### 3.2.2 | 2026-12-01\n- Fix") == (3, 2, 2)
    assert parse_wp_gravityforms_rce_version(
        '<script src="/wp-content/plugins/gravityforms/js/gravityforms.min.js?ver=3.2.3"></script>'
    ) == (3, 2, 3)
    assert parse_wp_gravityforms_rce_version("") is None


def test_is_wp_gravityforms_rce_vulnerable():
    assert is_wp_gravityforms_rce_vulnerable((3, 2, 2)) == (True, "3.2.3")
    assert is_wp_gravityforms_rce_vulnerable((3, 2, 3))[0] is False


def test_wp_gravityforms_rce_run_audit_and_local_scan(tmp_path):
    res_v = WPGravityFormsRCEAuditPlugin("https://wp.example.local", {"version": "3.2.2"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-121566"]
    assert res_v["cvss"] == 9.8

    res_ok = WPGravityFormsRCEAuditPlugin("https://wp.example.local", {"version": "3.2.3"}).run_audit()
    assert res_ok["status"] == "OK"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "gravityforms"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "change_log.txt").write_text("Gravity Forms\n### 3.2.1 | 2026-11-20\n", encoding="utf-8")
    res_dir = WPGravityFormsRCEAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.2.1"


def test_wp_gravityforms_rce_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"### 3.2.2 | 2026-12-01\n- Security updates.\n"
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPGravityFormsRCEAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.2.2"
