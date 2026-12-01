from plugins.wordpress.wp_remote_users_sync.wp_remote_users_sync_cve_2026_124997_audit import (
    WPRemoteUsersSyncAuditPlugin,
    is_wp_remote_users_sync_vulnerable,
    parse_wp_remote_users_sync_version,
)


def test_parse_wp_remote_users_sync_version():
    assert parse_wp_remote_users_sync_version("Stable tag: 2.3.0") == (2, 3, 0)
    assert parse_wp_remote_users_sync_version(
        '<script src="/wp-content/plugins/wp-remote-users-sync/assets/app.js?ver=2.3.1"></script>'
    ) == (2, 3, 1)
    assert parse_wp_remote_users_sync_version("") is None


def test_is_wp_remote_users_sync_vulnerable():
    assert is_wp_remote_users_sync_vulnerable((2, 3, 0))[0] is True
    assert is_wp_remote_users_sync_vulnerable((2, 2, 5))[0] is True
    assert is_wp_remote_users_sync_vulnerable((2, 3, 1))[0] is False


def test_wp_remote_users_sync_run_audit():
    res_v = WPRemoteUsersSyncAuditPlugin(
        "https://wp.example.local", {"plugin_version": "2.3.0"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-124997" in res_v["cve"]
    assert res_v["cvss"] == 9.8

    res_ok = WPRemoteUsersSyncAuditPlugin(
        "https://wp.example.local", {"plugin_version": "2.3.1"}
    ).run_audit()
    assert res_ok["status"] == "OK"
