from plugins.wordpress.wp_infocob_crm_forms.wp_infocob_crm_forms_cve_2026_130636_audit import (
    WPInfocobCrmFormsAuditPlugin,
    is_wp_infocob_crm_forms_vulnerable,
    parse_wp_infocob_crm_forms_version,
)


def test_parse_wp_infocob_crm_forms_version():
    assert parse_wp_infocob_crm_forms_version("Stable tag: 2.7.0") == (2, 7, 0)
    assert parse_wp_infocob_crm_forms_version(
        '<script src="/wp-content/plugins/infocob-crm-forms/assets/js/forms.js?ver=2.7.1"></script>'
    ) == (2, 7, 1)
    assert parse_wp_infocob_crm_forms_version("") is None


def test_is_wp_infocob_crm_forms_vulnerable():
    assert is_wp_infocob_crm_forms_vulnerable((2, 7, 0)) == (True, "2.7.1")
    assert is_wp_infocob_crm_forms_vulnerable((2, 0, 0))[0] is True
    assert is_wp_infocob_crm_forms_vulnerable((2, 7, 1))[0] is False


def test_wp_infocob_crm_forms_run_audit():
    res_v = WPInfocobCrmFormsAuditPlugin(
        "https://wp.example.local", {"plugin_version": "2.7.0"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-130636"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "2.7.1"

    res_ok = WPInfocobCrmFormsAuditPlugin(
        "https://wp.example.local", {"plugin_version": "2.7.1"}
    ).run_audit()
    assert res_ok["status"] == "OK"
