from plugins.wordpress.wp_listdom.wp_listdom_cve_2026_126756_audit import (
    WPListdomAuditPlugin,
    is_wp_listdom_vulnerable,
    parse_wp_listdom_version,
)


def test_parse_wp_listdom_version():
    assert parse_wp_listdom_version("Stable tag: 6.4.0") == (6, 4, 0)
    assert parse_wp_listdom_version(
        '<script src="/wp-content/plugins/listdom/assets/js/scripts.js?ver=6.4.1"></script>'
    ) == (6, 4, 1)
    assert parse_wp_listdom_version("") is None


def test_is_wp_listdom_vulnerable():
    assert is_wp_listdom_vulnerable((6, 4, 0)) == (True, "6.4.1")
    assert is_wp_listdom_vulnerable((5, 0, 0))[0] is True
    assert is_wp_listdom_vulnerable((6, 4, 1))[0] is False


def test_wp_listdom_run_audit():
    res_v = WPListdomAuditPlugin("https://wp.example.local", {"plugin_version": "6.4.0"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-126756" in res_v["cve"]
    assert res_v["cvss"] == 9.8

    res_ok = WPListdomAuditPlugin("https://wp.example.local", {"plugin_version": "6.4.1"}).run_audit()
    assert res_ok["status"] == "OK"
