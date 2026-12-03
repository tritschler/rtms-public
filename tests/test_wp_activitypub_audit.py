from plugins.wordpress.wp_activitypub.wp_activitypub_cve_2026_131965_audit import (
    WPActivityPubAuditPlugin,
    is_wp_activitypub_vulnerable,
    parse_wp_activitypub_version,
)


def test_parse_wp_activitypub_version():
    assert parse_wp_activitypub_version("Stable tag: 9.4.3") == (9, 4, 3)
    assert parse_wp_activitypub_version(
        '<script src="/wp-content/plugins/activitypub/assets/app.js?ver=9.4.4"></script>'
    ) == (9, 4, 4)
    assert parse_wp_activitypub_version("") is None


def test_is_wp_activitypub_vulnerable():
    assert is_wp_activitypub_vulnerable((7, 9, 9))[0] is False
    assert is_wp_activitypub_vulnerable((8, 0, 0)) == (True, "9.4.4")
    assert is_wp_activitypub_vulnerable((9, 4, 3)) == (True, "9.4.4")
    assert is_wp_activitypub_vulnerable((9, 4, 4))[0] is False


def test_wp_activitypub_run_audit():
    res_v = WPActivityPubAuditPlugin("https://wp.example.local", {"plugin_version": "9.4.3"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-131965" in res_v["cve"]
    assert res_v["cvss"] == 9.8

    res_ok = WPActivityPubAuditPlugin("https://wp.example.local", {"plugin_version": "9.4.4"}).run_audit()
    assert res_ok["status"] == "OK"
