from plugins.zimbra.zimbra_cve_2026_93646_audit import (
    ZIMBRA_CVES,
    ZIMBRA_XSS_CVES,
    ZimbraAuditPlugin,
    is_zimbra_version_vulnerable,
    parse_zimbra_version,
)


def test_parse_zimbra_version():
    assert parse_zimbra_version("10.1.20") == (10, 1, 20)
    assert parse_zimbra_version("Zimbra 10.1.21_GA_4715") == (10, 1, 21)
    assert parse_zimbra_version("Release 10.1.16.GA.4650.UBUNTU22_64") == (10, 1, 16)
    assert parse_zimbra_version("") is None


def test_is_zimbra_version_vulnerable():
    # 10.1.16 - 10.1.20: hits all 6 CVEs including CVE-2026-93646 (9.8)
    vuln_20, fixed_20, cves_20, cvss_20 = is_zimbra_version_vulnerable((10, 1, 20))
    assert vuln_20 is True
    assert fixed_20 == "10.1.22"
    assert set(cves_20) == set(ZIMBRA_CVES)
    assert cvss_20 == 9.8

    # 10.1.15 and 10.1.21: hits the 5 stored XSS CVEs (9.3)
    vuln_15, _, cves_15, cvss_15 = is_zimbra_version_vulnerable((10, 1, 15))
    assert vuln_15 is True
    assert set(cves_15) == set(ZIMBRA_XSS_CVES)
    assert cvss_15 == 9.3

    vuln_21, _, cves_21, cvss_21 = is_zimbra_version_vulnerable((10, 1, 21))
    assert vuln_21 is True
    assert "CVE-2026-93646" not in cves_21
    assert len(cves_21) == 5
    assert cvss_21 == 9.3

    # Patched / outside range
    assert is_zimbra_version_vulnerable((10, 1, 22))[0] is False
    assert is_zimbra_version_vulnerable((10, 0, 10))[0] is False


def test_zimbra_run_audit():
    res_v = ZimbraAuditPlugin("https://mail.example.com", {"zimbra_version": "10.1.20_GA_4712"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-93646" in res_v["cve"]
    assert len(res_v["cve"]) == 6
    assert res_v["cvss"] == 9.8

    res_ok = ZimbraAuditPlugin("https://mail.example.com", {"zimbra_version": "10.1.22"}).run_audit()
    assert res_ok["status"] == "OK"
