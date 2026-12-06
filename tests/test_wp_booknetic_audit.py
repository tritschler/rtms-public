from plugins.wordpress.wp_booknetic.wp_booknetic_cve_2026_138480_audit import (
    WPBookneticAuditPlugin,
    is_wp_booknetic_vulnerable,
    parse_wp_booknetic_version,
)


def test_parse_wp_booknetic_version():
    assert parse_wp_booknetic_version("Stable tag: 6.1.9") == (6, 1, 9)
    assert parse_wp_booknetic_version(
        '<script src="/wp-content/plugins/booknetic/assets/frontend/js/booknetic.js?ver=6.2.0"></script>'
    ) == (6, 2, 0)
    assert parse_wp_booknetic_version("") is None


def test_is_wp_booknetic_vulnerable():
    assert is_wp_booknetic_vulnerable((6, 1, 9)) == (True, "6.2.0")
    assert is_wp_booknetic_vulnerable((5, 0, 0))[0] is True
    assert is_wp_booknetic_vulnerable((6, 2, 0))[0] is False


def test_wp_booknetic_run_audit():
    res_v = WPBookneticAuditPlugin(
        "https://wp.example.local", {"plugin_version": "6.1.9"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-138480"]
    assert res_v["cvss"] == 9.3
    assert res_v["fixed_version"] == "6.2.0"

    res_ok = WPBookneticAuditPlugin(
        "https://wp.example.local", {"plugin_version": "6.2.0"}
    ).run_audit()
    assert res_ok["status"] == "OK"
