from plugins.veeam.veeam_cve_2026_108144_audit import (
    VEEAM_ONE_13_CVES,
    VEEAM_VBR_12_CVES,
    VEEAM_VBR_13_CVES,
    VeeamAuditPlugin,
    is_veeam_version_vulnerable,
    parse_veeam_version,
)


def test_parse_veeam_version():
    assert parse_veeam_version("13.0.1.1071") == (13, 0, 1, 1071)
    assert parse_veeam_version("13.1.2") == (13, 1, 2, 0)
    assert parse_veeam_version("Veeam Backup & Replication 12.3.2.4165") == (12, 3, 2, 4165)
    assert parse_veeam_version("Veeam ONE 13.0.0.5000") == (13, 0, 0, 5000)
    assert parse_veeam_version("") is None


def test_is_veeam_version_vulnerable():
    # VBR 13.0 < 13.1.2 -> 6 CVEs (CVSS 9.5)
    vuln_13, fixed_13, cves_13, cvss_13 = is_veeam_version_vulnerable((13, 0, 1, 1071), product="vbr")
    assert vuln_13 is True
    assert fixed_13 == "13.1.2"
    assert set(cves_13) == set(VEEAM_VBR_13_CVES)
    assert cvss_13 == 9.5

    # VBR 12.x < 12.3.2.4934 -> 3 CVEs (CVSS 9.4)
    vuln_12, fixed_12, cves_12, cvss_12 = is_veeam_version_vulnerable((12, 3, 2, 4165), product="vbr")
    assert vuln_12 is True
    assert fixed_12 == "12.3.2.4934"
    assert set(cves_12) == set(VEEAM_VBR_12_CVES)
    assert cvss_12 == 9.4

    # VBR Patched
    assert is_veeam_version_vulnerable((12, 3, 2, 4934), product="vbr")[0] is False
    assert is_veeam_version_vulnerable((13, 1, 2, 0), product="vbr")[0] is False

    # Veeam ONE 13.0 < 13.1.0.7940 -> 2 CVEs (CVSS 9.3)
    vuln_one, fixed_one, cves_one, cvss_one = is_veeam_version_vulnerable((13, 0, 0, 5000), product="one")
    assert vuln_one is True
    assert fixed_one == "13.1.0.7940"
    assert set(cves_one) == set(VEEAM_ONE_13_CVES)
    assert cvss_one == 9.3
    assert is_veeam_version_vulnerable((13, 1, 0, 7940), product="one")[0] is False


def test_veeam_run_audit():
    res_vbr = VeeamAuditPlugin("https://vbr.example.local:9419", {"veeam_version": "13.0.1.1071"}).run_audit()
    assert res_vbr["status"] == "Vulnerable"
    assert "CVE-2026-108144" in res_vbr["cve"]
    assert res_vbr["cvss"] == 9.5

    res_one = VeeamAuditPlugin(
        "https://veeamone.example.local",
        {"veeam_version": "Veeam ONE 13.0.0.5000"},
    ).run_audit()
    assert res_one["status"] == "Vulnerable"
    assert "CVE-2026-107668" in res_one["cve"]
    assert res_one["fixed_version"] == "13.1.0.7940"

    res_ok = VeeamAuditPlugin("https://vbr.example.local:9419", {"veeam_version": "13.1.2"}).run_audit()
    assert res_ok["status"] == "OK"
