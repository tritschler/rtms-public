from plugins.xwiki.xwiki_cve_2026_149710_audit import (
    XWikiAuditPlugin,
    evaluate_xwiki_version,
    is_pro_macros_version_vulnerable,
    is_xwiki_version_vulnerable,
    parse_xwiki_version,
)


def test_parse_xwiki_version():
    assert parse_xwiki_version("16.10.17") == (16, 10, 17, 4, 0)
    assert parse_xwiki_version("18.5.0RC1") == (18, 5, 0, 3, 1)
    assert parse_xwiki_version("18.5.0-rc-1") == (18, 5, 0, 3, 1)
    assert parse_xwiki_version("5.3-milestone-2") == (5, 3, 0, 0, 2)
    assert parse_xwiki_version("1.1RC2") == (1, 1, 0, 3, 2)
    assert parse_xwiki_version("<xwiki><version>17.10.9</version></xwiki>") == (17, 10, 9, 4, 0)
    assert parse_xwiki_version("XWiki Enterprise 18.4.1") == (18, 4, 1, 4, 0)
    assert parse_xwiki_version("") is None


def test_is_xwiki_version_vulnerable():
    assert is_xwiki_version_vulnerable(parse_xwiki_version("1.1RC1"))[0] is False
    assert is_xwiki_version_vulnerable(parse_xwiki_version("1.1RC2"))[0] is True
    assert is_xwiki_version_vulnerable(parse_xwiki_version("15.10.12"))[:2] == (True, "16.10.18")
    assert is_xwiki_version_vulnerable(parse_xwiki_version("16.10.17"))[:2] == (True, "16.10.18")
    assert is_xwiki_version_vulnerable(parse_xwiki_version("16.10.18"))[0] is False
    assert is_xwiki_version_vulnerable(parse_xwiki_version("17.10.9"))[:2] == (True, "17.10.10")
    assert is_xwiki_version_vulnerable(parse_xwiki_version("17.10.10"))[0] is False
    assert is_xwiki_version_vulnerable(parse_xwiki_version("18.4.0"))[:2] == (True, "18.4.1")
    assert is_xwiki_version_vulnerable(parse_xwiki_version("18.4.1"))[0] is False
    assert is_xwiki_version_vulnerable(parse_xwiki_version("18.5.0M1"))[0] is True
    assert is_xwiki_version_vulnerable(parse_xwiki_version("18.5.0RC1"))[0] is False
    assert is_xwiki_version_vulnerable(parse_xwiki_version("18.5.0"))[0] is False


def test_evaluate_xwiki_multi_cve():
    # 16.10.5 -> CVE-2026-149710 & CVE-2026-152679 (152762 starts at 16.10.6)
    vuln, cves, cvss, fixed, _ = evaluate_xwiki_version(parse_xwiki_version("16.10.5"))
    assert vuln is True
    assert cves == ["CVE-2026-149710", "CVE-2026-152679"]
    assert cvss == 9.3
    assert fixed == "16.10.18"

    # 16.10.17 -> all 3 core CVEs
    vuln, cves, cvss, fixed, _ = evaluate_xwiki_version(parse_xwiki_version("16.10.17"))
    assert vuln is True
    assert cves == ["CVE-2026-149710", "CVE-2026-152679", "CVE-2026-152762"]
    assert cvss == 9.3
    assert fixed == "16.10.18"

    # 17.10.8 -> all 3 core CVEs
    vuln, cves, cvss, fixed, _ = evaluate_xwiki_version(parse_xwiki_version("17.10.8"))
    assert vuln is True
    assert cves == ["CVE-2026-149710", "CVE-2026-152679", "CVE-2026-152762"]
    assert cvss == 9.3
    assert fixed == "17.10.10"

    # 17.10.9 -> only CVE-2026-149710 remains
    vuln, cves, cvss, fixed, _ = evaluate_xwiki_version(parse_xwiki_version("17.10.9"))
    assert vuln is True
    assert cves == ["CVE-2026-149710"]
    assert cvss == 9.2
    assert fixed == "17.10.10"

    # 18.4.0 -> CVE-2026-149710 and CVE-2026-152762 (152679 patched in 18.4.0)
    vuln, cves, cvss, fixed, _ = evaluate_xwiki_version(parse_xwiki_version("18.4.0"))
    assert vuln is True
    assert cves == ["CVE-2026-149710", "CVE-2026-152762"]
    assert cvss == 9.3
    assert fixed == "18.4.1"


def test_pro_macros_version():
    assert is_pro_macros_version_vulnerable(parse_xwiki_version("1.31.2"))[:2] == (True, "1.31.3")
    assert is_pro_macros_version_vulnerable(parse_xwiki_version("1.31.3"))[0] is False


def test_xwiki_run_audit():
    res_vuln = XWikiAuditPlugin("https://wiki.example.local", {"xwiki_version": "17.10.9"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-149710"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["detected_version"] == "17.10.9"
    assert res_vuln["fixed_version"] == "17.10.10"

    res_multi = XWikiAuditPlugin("https://wiki.example.local", {"xwiki_version": "17.10.8"}).run_audit()
    assert res_multi["status"] == "Vulnerable"
    assert set(res_multi["cve"]) == {"CVE-2026-149710", "CVE-2026-152679", "CVE-2026-152762"}
    assert res_multi["cvss"] == 9.3

    res_pm = XWikiAuditPlugin(
        "https://wiki.example.local",
        {"xwiki_version": "18.4.1", "pro_macros_version": "1.31.2"},
    ).run_audit()
    assert res_pm["status"] == "Vulnerable"
    assert res_pm["cve"] == ["CVE-2026-151668"]
    assert res_pm["cvss"] == 9.3

    res_ok = XWikiAuditPlugin("https://wiki.example.local", {"xwiki_version": "16.10.18"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = XWikiAuditPlugin("https://wiki.example.local", {"xwiki_version": "not-a-version"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
