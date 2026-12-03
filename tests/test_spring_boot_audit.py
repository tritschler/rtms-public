from plugins.spring_boot.spring_boot_cve_2026_59411_audit import (
    SpringBootAuditPlugin,
    is_spring_boot_version_vulnerable,
    parse_spring_boot_version,
)


def test_parse_spring_boot_version():
    assert parse_spring_boot_version("3.5.17") == (3, 5, 17, 0)
    assert parse_spring_boot_version("4.0.9.1") == (4, 0, 9, 1)
    assert parse_spring_boot_version('{"springBootVersion": "4.1.2"}') == (4, 1, 2, 0)
    assert parse_spring_boot_version("Spring Boot 3.4.18") == (3, 4, 18, 0)
    assert parse_spring_boot_version("") is None


def test_is_spring_boot_version_vulnerable():
    assert is_spring_boot_version_vulnerable((2, 7, 35, 0)) == (True, "2.7.36", ["CVE-2026-59414"])
    assert is_spring_boot_version_vulnerable((2, 7, 36, 0))[0] is False

    assert is_spring_boot_version_vulnerable((3, 4, 18, 0)) == (True, "3.4.19", ["CVE-2026-59414"])
    assert is_spring_boot_version_vulnerable((3, 4, 19, 0))[0] is False

    vuln_35, fix_35, cves_35 = is_spring_boot_version_vulnerable((3, 5, 17, 0))
    assert vuln_35 is True
    assert fix_35 == "3.5.18"
    assert set(cves_35) == {"CVE-2026-59411", "CVE-2026-59414"}
    assert is_spring_boot_version_vulnerable((3, 5, 18, 0))[0] is False

    vuln_40, _, cves_40 = is_spring_boot_version_vulnerable((4, 0, 9, 0))
    assert vuln_40 is True
    assert set(cves_40) == {"CVE-2026-59411", "CVE-2026-59414"}
    assert is_spring_boot_version_vulnerable((4, 0, 9, 1))[0] is False
    assert is_spring_boot_version_vulnerable((4, 0, 10, 0))[0] is False

    vuln_41, _, cves_41 = is_spring_boot_version_vulnerable((4, 1, 2, 0))
    assert vuln_41 is True
    assert set(cves_41) == {"CVE-2026-59411", "CVE-2026-59414"}
    assert is_spring_boot_version_vulnerable((4, 1, 2, 1))[0] is False
    assert is_spring_boot_version_vulnerable((4, 1, 3, 0))[0] is False


def test_spring_boot_run_audit():
    res_v = SpringBootAuditPlugin("https://app.example.com", {"spring_boot_version": "3.5.17"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-59411" in res_v["cve"]
    assert "CVE-2026-59414" in res_v["cve"]

    res_ok = SpringBootAuditPlugin("https://app.example.com", {"spring_boot_version": "3.5.18"}).run_audit()
    assert res_ok["status"] == "OK"
