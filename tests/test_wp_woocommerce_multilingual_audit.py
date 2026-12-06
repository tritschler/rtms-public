from plugins.wordpress.wp_woocommerce_multilingual.wp_woocommerce_multilingual_cve_2026_141060_audit import (
    WPWooCommerceMultilingualAuditPlugin,
    is_wp_woocommerce_multilingual_vulnerable,
    parse_wp_woocommerce_multilingual_version,
)


def test_parse_wp_woocommerce_multilingual_version():
    assert parse_wp_woocommerce_multilingual_version("Stable tag: 5.9.1") == (5, 9, 1)
    assert parse_wp_woocommerce_multilingual_version(
        '<script src="/wp-content/plugins/woocommerce-multilingual/res/js/cart_widget.min.js?ver=5.9.2"></script>'
    ) == (5, 9, 2)
    assert parse_wp_woocommerce_multilingual_version("") is None


def test_is_wp_woocommerce_multilingual_vulnerable():
    assert is_wp_woocommerce_multilingual_vulnerable((5, 9, 1)) == (True, "5.9.2")
    assert is_wp_woocommerce_multilingual_vulnerable((5, 3, 0))[0] is True
    assert is_wp_woocommerce_multilingual_vulnerable((5, 9, 2))[0] is False


def test_wp_woocommerce_multilingual_run_audit():
    res_v = WPWooCommerceMultilingualAuditPlugin(
        "https://wp.example.local", {"plugin_version": "5.9.1"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-141060"]
    assert res_v["cvss"] == 9.4
    assert res_v["fixed_version"] == "5.9.2"

    res_ok = WPWooCommerceMultilingualAuditPlugin(
        "https://wp.example.local", {"plugin_version": "5.9.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"
