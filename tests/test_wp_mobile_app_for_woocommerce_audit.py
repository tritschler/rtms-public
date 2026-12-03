from plugins.wordpress.wp_mobile_app_for_woocommerce.wp_mobile_app_for_woocommerce_cve_2026_136043_audit import (
    WPMobileAppForWooCommerceAuditPlugin,
    is_wp_mobile_app_woocommerce_vulnerable,
    parse_wp_mobile_app_woocommerce_version,
)


def test_parse_wp_mobile_app_woocommerce_version():
    assert parse_wp_mobile_app_woocommerce_version("Stable tag: 0.5.1") == (0, 5, 1)
    assert parse_wp_mobile_app_woocommerce_version(
        '<script src="/wp-content/plugins/mobile-app-for-woocommerce/assets/app.js?ver=0.5.2"></script>'
    ) == (0, 5, 2)
    assert parse_wp_mobile_app_woocommerce_version("") is None


def test_is_wp_mobile_app_woocommerce_vulnerable():
    assert is_wp_mobile_app_woocommerce_vulnerable((0, 5, 1)) == (True, "0.5.2")
    assert is_wp_mobile_app_woocommerce_vulnerable((0, 4, 0))[0] is True
    assert is_wp_mobile_app_woocommerce_vulnerable((0, 5, 2))[0] is False


def test_wp_mobile_app_woocommerce_run_audit():
    res_v = WPMobileAppForWooCommerceAuditPlugin("https://shop.example.local", {"plugin_version": "0.5.1"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-136043" in res_v["cve"]
    assert res_v["cvss"] == 9.8

    res_ok = WPMobileAppForWooCommerceAuditPlugin("https://shop.example.local", {"plugin_version": "0.5.2"}).run_audit()
    assert res_ok["status"] == "OK"
