from plugins.wordpress.wp_zombify.wp_zombify_cve_2025_8387_audit import (
    WPZombifyAuditPlugin,
    is_wp_zombify_vulnerable,
    parse_wp_zombify_version,
)


def test_parse_wp_zombify_version():
    assert parse_wp_zombify_version("Stable tag: 1.7.5") == (1, 7, 5)
    assert parse_wp_zombify_version(
        '<script src="/wp-content/plugins/zombify/assets/js/main.js?ver=1.7.6"></script>'
    ) == (1, 7, 6)
    assert parse_wp_zombify_version("1.7") == (1, 7, 0)
    assert parse_wp_zombify_version("") is None


def test_is_wp_zombify_vulnerable():
    assert is_wp_zombify_vulnerable((1, 7, 5)) == (True, "1.7.6")
    assert is_wp_zombify_vulnerable((1, 0, 0))[0] is True
    assert is_wp_zombify_vulnerable((1, 7, 6))[0] is False


def test_wp_zombify_run_audit():
    res_v = WPZombifyAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.7.5"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2025-8387"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "1.7.6"

    res_ok = WPZombifyAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.7.6"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = WPZombifyAuditPlugin(
        "https://wp.example.local", {"plugin_version": "not-a-version"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"
