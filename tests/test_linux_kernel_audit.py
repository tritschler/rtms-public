from plugins.linux_kernel.linux_kernel_cve_2026_139768_audit import (
    ALL_LINUX_KERNEL_CVES,
    LinuxKernelAuditPlugin,
    is_linux_kernel_vulnerable,
    parse_linux_kernel_version,
)


def test_parse_linux_kernel_version():
    assert parse_linux_kernel_version("6.12.118-generic") == (6, 12, 118)
    assert parse_linux_kernel_version("Linux 6.18.65-1-lts") == (6, 18, 65)
    assert parse_linux_kernel_version("7.3.6") == (7, 3, 6)
    assert parse_linux_kernel_version("") is None


def test_is_linux_kernel_vulnerable():
    # Kernel 6.16.1 hits all 15 CVEs including CVE-2026-100100 (introduced in 6.16)
    vuln_616, fixed_616, cves_616, cvss_616 = is_linux_kernel_vulnerable((6, 16, 1))
    assert vuln_616 is True
    assert fixed_616 == "6.18.65"
    assert len(cves_616) == 15
    assert set(cves_616) == set(ALL_LINUX_KERNEL_CVES)
    assert cvss_616 == 9.8

    # Kernel 6.12.118 hits 14 CVEs (excludes CVE-2026-100100 introduced in 6.16)
    vuln_612, fixed_612, cves_612, _ = is_linux_kernel_vulnerable((6, 12, 118))
    assert vuln_612 is True
    assert fixed_612 == "6.12.119"
    assert "CVE-2026-139768" in cves_612
    assert "CVE-2026-100100" not in cves_612

    # Kernel 5.4.120 includes CVE-2026-139121 backport, excludes 5.8+ rnbd-srv CVEs
    vuln_54, _, cves_54, _ = is_linux_kernel_vulnerable((5, 4, 120))
    assert vuln_54 is True
    assert "CVE-2026-139121" in cves_54
    assert "CVE-2026-139115" not in cves_54

    # Patched branches
    assert is_linux_kernel_vulnerable((6, 12, 119))[0] is False
    assert is_linux_kernel_vulnerable((6, 18, 65))[0] is False
    assert is_linux_kernel_vulnerable((7, 3, 6))[0] is False
    assert is_linux_kernel_vulnerable((7, 4, 0))[0] is False


def test_linux_kernel_run_audit():
    res_v = LinuxKernelAuditPlugin(
        "srv01.example.local", {"kernel_version": "6.16.2-generic"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 15
    assert res_v["cvss"] == 9.8

    res_ok = LinuxKernelAuditPlugin(
        "srv01.example.local", {"kernel_version": "6.18.65-1"}
    ).run_audit()
    assert res_ok["status"] == "OK"
