from plugins.wordpress.wp_3d_print_pricing_calculator.wp_3d_print_pricing_calculator_cve_2026_119231_audit import (
    WP3DPrintPricingCalculatorAuditPlugin,
    is_wp_3d_print_calc_vulnerable,
    parse_wp_3d_print_calc_version,
)


def test_parse_wp_3d_print_calc_version():
    assert parse_wp_3d_print_calc_version("Stable tag: 1.4.8.9") == (1, 4, 8, 9)
    assert parse_wp_3d_print_calc_version(
        '<script src="/wp-content/plugins/3d-print-pricing-calculator/js/calc.js?ver=1.4.8.10"></script>'
    ) == (1, 4, 8, 10)
    assert parse_wp_3d_print_calc_version("") is None


def test_is_wp_3d_print_calc_vulnerable():
    assert is_wp_3d_print_calc_vulnerable((1, 4, 8, 9)) == (True, "1.4.8.10")
    assert is_wp_3d_print_calc_vulnerable((1, 4, 0, 0))[0] is True
    assert is_wp_3d_print_calc_vulnerable((1, 4, 8, 10))[0] is False


def test_wp_3d_print_calc_run_audit():
    res_v = WP3DPrintPricingCalculatorAuditPlugin("https://wp.example.local", {"plugin_version": "1.4.8.9"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-119231" in res_v["cve"]
    assert res_v["cvss"] == 9.1

    res_ok = WP3DPrintPricingCalculatorAuditPlugin("https://wp.example.local", {"plugin_version": "1.4.8.10"}).run_audit()
    assert res_ok["status"] == "OK"
