from plugins.wordpress.wp_locateandfilter.wp_locateandfilter_cve_2026_116625_audit import (
    WPLocateAndFilterAuditPlugin,
    is_wp_locateandfilter_vulnerable,
    parse_wp_locateandfilter_version,
)


def test_parse_wp_locateandfilter_version():
    assert parse_wp_locateandfilter_version("Stable tag: 1.7.1") == (1, 7, 1)
    assert parse_wp_locateandfilter_version(
        '<script src="/wp-content/plugins/locateandfilter/assets/js/app.js?ver=1.7.2"></script>'
    ) == (1, 7, 2)
    assert parse_wp_locateandfilter_version("") is None


def test_is_wp_locateandfilter_vulnerable():
    assert is_wp_locateandfilter_vulnerable((1, 7, 1)) == (True, "1.7.2")
    assert is_wp_locateandfilter_vulnerable((1, 0, 0))[0] is True
    assert is_wp_locateandfilter_vulnerable((1, 7, 2))[0] is False


def test_wp_locateandfilter_run_audit():
    res_v = WPLocateAndFilterAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.7.1"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-116625"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "1.7.2"

    res_ok = WPLocateAndFilterAuditPlugin(
        "https://wp.example.local", {"plugin_version": "1.7.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"
