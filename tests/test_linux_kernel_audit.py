from plugins.linux_kernel.linux_kernel_cve_2026_139768_audit import (
    ALL_LINUX_KERNEL_CVES,
    LinuxKernelAuditPlugin,
    is_linux_kernel_vulnerable,
    parse_linux_kernel_version,
)


def test_parse_linux_kernel_version():
    assert parse_linux_kernel_version("6.12.120-generic") == (6, 12, 120)
    assert parse_linux_kernel_version("Linux 6.18.67-1-lts") == (6, 18, 67)
    assert parse_linux_kernel_version("7.3.8") == (7, 3, 8)
    assert parse_linux_kernel_version("") is None


def test_is_linux_kernel_vulnerable():
    # Kernel 6.16.1 hits all 21 CVEs including CVE-2026-100100 (introduced in 6.16)
    vuln_616, fixed_616, cves_616, cvss_616 = is_linux_kernel_vulnerable((6, 16, 1))
    assert vuln_616 is True
    assert fixed_616 == "6.18.67"
    assert len(cves_616) == 21
    assert set(cves_616) == set(ALL_LINUX_KERNEL_CVES)
    assert cvss_616 == 9.8

    # Kernel 6.12.118 hits 20 CVEs (excludes CVE-2026-100100 introduced in 6.16)
    vuln_612, fixed_612, cves_612, _ = is_linux_kernel_vulnerable((6, 12, 118))
    assert vuln_612 is True
    assert fixed_612 == "6.12.121"
    assert len(cves_612) == 20
    assert "CVE-2026-139768" in cves_612
    assert "CVE-2026-143152" in cves_612
    assert "CVE-2026-143522" in cves_612
    assert "CVE-2026-143551" in cves_612
    assert "CVE-2026-143754" in cves_612
    assert "CVE-2026-100100" not in cves_612

    # Kernel 6.12.119 has Nov/Dec3 18 CVEs fixed, but still hits the 3 Dec 7 CVEs
    vuln_612_119, fixed_612_119, cves_612_119, cvss_612_119 = is_linux_kernel_vulnerable((6, 12, 119))
    assert vuln_612_119 is True
    assert fixed_612_119 == "6.12.121"
    assert set(cves_612_119) == {"CVE-2026-143522", "CVE-2026-143551", "CVE-2026-143754"}
    assert cvss_612_119 == 9.8

    # Kernel 5.15.180 hits CVE-2026-143211 backport; 5.15.227 excludes CVE-2026-143211
    _, _, cves_515_vuln, _ = is_linux_kernel_vulnerable((5, 15, 180))
    assert "CVE-2026-143211" in cves_515_vuln
    _, _, cves_515_fixed, _ = is_linux_kernel_vulnerable((5, 15, 227))
    assert "CVE-2026-143211" not in cves_515_fixed

    # Kernel 5.4.120 includes CVE-2026-143522 (3.11+) & CVE-2026-143551 (4.7+), excludes CVE-2026-143754 (5.13+)
    vuln_54, _, cves_54, _ = is_linux_kernel_vulnerable((5, 4, 120))
    assert vuln_54 is True
    assert "CVE-2026-139121" in cves_54
    assert "CVE-2026-143152" in cves_54
    assert "CVE-2026-143522" in cves_54
    assert "CVE-2026-143551" in cves_54
    assert "CVE-2026-143754" not in cves_54
    assert "CVE-2026-143156" not in cves_54
    assert "CVE-2026-139115" not in cves_54

    # Fully patched branches
    assert is_linux_kernel_vulnerable((6, 12, 121))[0] is False
    assert is_linux_kernel_vulnerable((6, 18, 67))[0] is False
    assert is_linux_kernel_vulnerable((7, 3, 8))[0] is False
    assert is_linux_kernel_vulnerable((7, 4, 0))[0] is False


def test_linux_kernel_run_audit():
    res_v = LinuxKernelAuditPlugin(
        "srv01.example.local", {"kernel_version": "6.16.2-generic"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 21
    assert res_v["cvss"] == 9.8

    res_ok = LinuxKernelAuditPlugin(
        "srv01.example.local", {"kernel_version": "6.18.67-1"}
    ).run_audit()
    assert res_ok["status"] == "OK"
