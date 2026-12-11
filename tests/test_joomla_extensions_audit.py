from plugins.joomla_extensions.joomla_extensions_cve_2026_141957_audit import (
    JoomlaExtensionsAuditPlugin,
    evaluate_joomla_extension,
    parse_extension_version_spec,
    parse_joomla_extension_version,
)


def test_parse_joomla_extension_version():
    xml = "<extension type='component'><name>com_vikappointments</name><version>1.7.11</version></extension>"
    assert parse_joomla_extension_version(xml) == (1, 7, 11)
    assert parse_joomla_extension_version("6.5.15") == (6, 5, 15)
    assert parse_joomla_extension_version("") is None

    assert parse_extension_version_spec("vikappointments:1.7.9") == ("vikappointments", (1, 7, 9))
    assert parse_extension_version_spec("joomgrabber=6.1.7") == ("joomgrabber", (6, 1, 7))
    assert parse_extension_version_spec("dropfiles:6.5.16") == ("dropfiles", (6, 5, 16))


def test_evaluate_joomla_extension():
    vuln_va_both, cves_va_both, cvss_va_both, fixed_va, _ = evaluate_joomla_extension(
        "vikappointments", (1, 7, 9)
    )
    assert vuln_va_both is True
    assert set(cves_va_both) == {"CVE-2026-141957", "CVE-2026-141960"}
    assert cvss_va_both == 9.5
    assert fixed_va == "1.7.12"

    vuln_va_upload, cves_va_upload, _, _, _ = evaluate_joomla_extension("vikappointments", (1, 7, 11))
    assert vuln_va_upload is True
    assert cves_va_upload == ["CVE-2026-141957"]

    assert evaluate_joomla_extension("vikappointments", (1, 7, 12))[0] is False

    vuln_jg, cves_jg, cvss_jg, fixed_jg, _ = evaluate_joomla_extension("joomgrabber", (6, 1, 7))
    assert vuln_jg is True
    assert cves_jg == ["CVE-2026-136772"]
    assert cvss_jg == 9.5
    assert fixed_jg == "6.1.8"
    assert evaluate_joomla_extension("joomgrabber", (6, 1, 8))[0] is False

    vuln_df, cves_df, cvss_df, fixed_df, _ = evaluate_joomla_extension("dropfiles", (6, 5, 15))
    assert vuln_df is True
    assert cves_df == ["CVE-2026-141215"]
    assert cvss_df == 9.0
    assert fixed_df == "6.5.16"
    assert evaluate_joomla_extension("dropfiles", (6, 5, 16))[0] is False


def test_joomla_extensions_run_audit():
    res_va = JoomlaExtensionsAuditPlugin(
        "https://cms.example.local", {"version": "vikappointments:1.7.9"}
    ).run_audit()
    assert res_va["status"] == "Vulnerable"
    assert set(res_va["cve"]) == {"CVE-2026-141957", "CVE-2026-141960"}
    assert res_va["cvss"] == 9.5

    res_jg = JoomlaExtensionsAuditPlugin(
        "https://cms.example.local", {"extension": "joomgrabber", "version": "6.1.7"}
    ).run_audit()
    assert res_jg["status"] == "Vulnerable"
    assert res_jg["cve"] == ["CVE-2026-136772"]

    res_df = JoomlaExtensionsAuditPlugin(
        "https://cms.example.local", {"dropfiles_version": "6.5.15"}
    ).run_audit()
    assert res_df["status"] == "Vulnerable"
    assert res_df["cve"] == ["CVE-2026-141215"]
    assert res_df["cvss"] == 9.0

    res_ok = JoomlaExtensionsAuditPlugin(
        "https://cms.example.local",
        {
            "vikappointments_version": "1.7.12",
            "joomgrabber_version": "6.1.8",
            "dropfiles_version": "6.5.16",
        },
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_ambiguous = JoomlaExtensionsAuditPlugin(
        "https://cms.example.local", {"version": "1.7.9"}
    ).run_audit()
    assert res_ambiguous["status"] == "Inconclusive"
