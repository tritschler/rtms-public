from plugins.snipe_it.snipe_it_cve_2026_145620_audit import (
    SnipeITAuditPlugin,
    is_snipe_it_version_vulnerable,
    parse_snipe_it_version,
)


def test_parse_snipe_it_version():
    assert parse_snipe_it_version("8.7.2") == (8, 7, 2)
    assert parse_snipe_it_version("Snipe-IT version v8.7.1 - build 15432") == (8, 7, 1)
    assert parse_snipe_it_version("Version v8.6.5 - build 14000") == (8, 6, 5)
    assert parse_snipe_it_version('{"version": "8.8.0"}') == (8, 8, 0)
    assert parse_snipe_it_version("") is None


def test_is_snipe_it_version_vulnerable():
    vuln_865, fixed_865, cves_865 = is_snipe_it_version_vulnerable((8, 6, 5))
    assert vuln_865 is True
    assert fixed_865 == "8.8.0"
    assert cves_865 == ["CVE-2026-145620"]

    vuln_870, fixed_870, cves_870 = is_snipe_it_version_vulnerable((8, 7, 0))
    assert vuln_870 is True
    assert fixed_870 == "8.8.0"
    assert set(cves_870) == {"CVE-2026-145620", "CVE-2026-145627"}

    vuln_879, _, cves_879 = is_snipe_it_version_vulnerable((8, 7, 9))
    assert vuln_879 is True
    assert set(cves_879) == {"CVE-2026-145620", "CVE-2026-145627"}

    assert is_snipe_it_version_vulnerable((8, 8, 0)) == (False, "8.8.0", [])


def test_snipe_it_run_audit():
    res_both = SnipeITAuditPlugin(
        "https://assets.example.local", {"snipe_it_version": "8.7.2"}
    ).run_audit()
    assert res_both["status"] == "Vulnerable"
    assert set(res_both["cve"]) == {"CVE-2026-145620", "CVE-2026-145627"}
    assert res_both["cvss"] == 9.3
    assert res_both["fixed_version"] == "8.8.0"

    res_xss = SnipeITAuditPlugin(
        "https://assets.example.local", {"snipe_it_version": "8.6.4"}
    ).run_audit()
    assert res_xss["status"] == "Vulnerable"
    assert res_xss["cve"] == ["CVE-2026-145620"]

    res_ok = SnipeITAuditPlugin(
        "https://assets.example.local", {"snipe_it_version": "8.8.0"}
    ).run_audit()
    assert res_ok["status"] == "OK"
