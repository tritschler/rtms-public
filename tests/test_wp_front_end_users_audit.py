from unittest.mock import MagicMock, patch

from plugins.wordpress.wp_front_end_users.wp_front_end_users_cve_2026_83529_audit import (
    WPFrontEndUsersAuditPlugin,
    is_wp_front_end_users_vulnerable,
    parse_wp_front_end_users_version,
)


def test_parse_wp_front_end_users_version():
    assert parse_wp_front_end_users_version("Stable tag: 3.2.35") == (3, 2, 35)
    assert parse_wp_front_end_users_version(
        '<script src="/wp-content/plugins/front-end-only-users/assets/js/feu.js?ver=3.2.36"></script>'
    ) == (3, 2, 36)
    assert parse_wp_front_end_users_version("3.2") == (3, 2, 0)
    assert parse_wp_front_end_users_version("") is None


def test_is_wp_front_end_users_vulnerable():
    assert is_wp_front_end_users_vulnerable((3, 2, 35)) == (True, "3.2.36")
    assert is_wp_front_end_users_vulnerable((3, 0, 0))[0] is True
    assert is_wp_front_end_users_vulnerable((3, 2, 36))[0] is False
    assert is_wp_front_end_users_vulnerable((4, 0, 0))[0] is False


def test_wp_front_end_users_run_audit_and_local_scan(tmp_path):
    res_v = WPFrontEndUsersAuditPlugin(
        "https://wp.example.local", {"plugin_version": "3.2.35"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-83529"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "3.2.36"

    res_ok = WPFrontEndUsersAuditPlugin(
        "https://wp.example.local", {"plugin_version": "3.2.36"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = WPFrontEndUsersAuditPlugin(
        "https://wp.example.local", {"plugin_version": "not-a-version"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"

    plugin_dir = tmp_path / "wp-content" / "plugins" / "front-end-only-users"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "readme.txt").write_text(
        "=== Front End Users ===\nStable tag: 3.2.30\n",
        encoding="utf-8",
    )
    res_dir = WPFrontEndUsersAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.2.30"


def test_wp_front_end_users_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.read.return_value = b"=== Front End Users ===\nStable tag: 3.2.35\n"

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = WPFrontEndUsersAuditPlugin("https://wp.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.2.35"
    assert res["fixed_version"] == "3.2.36"
