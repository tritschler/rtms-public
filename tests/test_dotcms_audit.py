from plugins.dotcms.dotcms_cve_2026_126099_audit import (
    DOTCMS_CVES,
    DotCMSAuditPlugin,
    format_dotcms_version,
    is_dotcms_version_vulnerable,
    parse_dotcms_version,
)


def test_parse_dotcms_version():
    assert parse_dotcms_version("26.11.03-01") == ("mainline", (26, 11, 3, 1))
    assert parse_dotcms_version("dotCMS 26.11.09-01") == ("mainline", (26, 11, 9, 1))
    assert parse_dotcms_version("X-dotCMS-Version: 26.10.22-01") == ("mainline", (26, 10, 22, 1))
    assert parse_dotcms_version('{"version": "26.10.23-02"}') == ("mainline", (26, 10, 23, 2))
    assert parse_dotcms_version("25.07.10 LTS v24") == ("lts", (25, 7, 10, 24))
    assert parse_dotcms_version("25.07.10_lts_v28") == ("lts", (25, 7, 10, 28))
    assert parse_dotcms_version("25.07.10 LTS") == ("lts", (25, 7, 10, 0))
    assert parse_dotcms_version("5.3.8") == ("mainline", (5, 3, 8, 0))
    assert parse_dotcms_version("") is None


def test_is_dotcms_version_vulnerable_mainline():
    # Old mainline release: affected by all 8 CVEs
    vuln_old, fixed_old, cves_old, cvss_old = is_dotcms_version_vulnerable(("mainline", (26, 9, 1, 1)))
    assert vuln_old is True
    assert fixed_old == "26.11.09-01"
    assert set(cves_old) == set(DOTCMS_CVES)
    assert cvss_old == 9.4

    # 26.10.19-01: patched 64884, 64883, 115523; still affected by 5 CVEs
    vuln_mid, _, cves_mid, cvss_mid = is_dotcms_version_vulnerable(("mainline", (26, 10, 19, 1)))
    assert vuln_mid is True
    assert set(cves_mid) == {
        "CVE-2026-126099",
        "CVE-2026-126106",
        "CVE-2026-115977",
        "CVE-2026-115991",
        "CVE-2026-126111",
    }
    assert cvss_mid == 9.4

    # 26.11.06-03: only CVE-2026-126106 (< 26.11.09-01) remains
    vuln_late, _, cves_late, cvss_late = is_dotcms_version_vulnerable(("mainline", (26, 11, 6, 3)))
    assert vuln_late is True
    assert cves_late == ["CVE-2026-126106"]
    assert cvss_late == 9.2

    # Patched mainline
    assert is_dotcms_version_vulnerable(("mainline", (26, 11, 9, 1)))[0] is False
    assert is_dotcms_version_vulnerable(("mainline", (26, 12, 1, 1)))[0] is False


def test_is_dotcms_version_vulnerable_lts():
    # 25.07.10 LTS v20: all 8 CVEs
    vuln_20, fixed_20, cves_20, cvss_20 = is_dotcms_version_vulnerable(("lts", (25, 7, 10, 20)))
    assert vuln_20 is True
    assert fixed_20 == "25.07.10 LTS v28"
    assert len(cves_20) == 8
    assert cvss_20 == 9.4

    # 25.07.10 LTS v24: 3 CVEs remaining (126099, 126106, 126111)
    vuln_24, _, cves_24, _ = is_dotcms_version_vulnerable(("lts", (25, 7, 10, 24)))
    assert vuln_24 is True
    assert set(cves_24) == {"CVE-2026-126099", "CVE-2026-126106", "CVE-2026-126111"}

    # 25.07.10 LTS v28: compliant
    assert is_dotcms_version_vulnerable(("lts", (25, 7, 10, 28)))[0] is False


def test_dotcms_run_audit():
    res_v = DotCMSAuditPlugin("https://cms.example.com", {"dotcms_version": "26.11.03-01"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert set(res_v["cve"]) == {"CVE-2026-126099", "CVE-2026-126106"}
    assert res_v["cvss"] == 9.4
    assert res_v["fixed_version"] == "26.11.09-01"

    res_lts_ok = DotCMSAuditPlugin("https://cms.example.com", {"dotcms_version": "25.07.10 LTS v28"}).run_audit()
    assert res_lts_ok["status"] == "OK"
    assert format_dotcms_version(("lts", (25, 7, 10, 28))) == "25.07.10 LTS v28"

    res_ok = DotCMSAuditPlugin("https://cms.example.com", {"dotcms_version": "26.11.09-01"}).run_audit()
    assert res_ok["status"] == "OK"
