"""
test_synology_dsm_audit.py - Unit tests for Synology DiskStation Manager (DSM),
Central Management System (CMS), and MailPlus Server Multi-CVE Compliance Audit.
"""

from plugins.synology_dsm.synology_dsm_cve_2026_76954_audit import (
    SynologyDSMAuditPlugin,
    parse_synology_dsm_version,
    parse_synology_package_version,
    is_synology_dsm_version_vulnerable,
    is_synology_cms_version_vulnerable,
    is_synology_mailplus_version_vulnerable,
)


def test_plugin_metadata():
    plugin = SynologyDSMAuditPlugin()
    for cve in (
        "CVE-2026-13136",
        "CVE-2025-15660",
        "CVE-2026-13660",
        "CVE-2026-18919",
        "CVE-2026-19214",
        "CVE-2026-19215",
        "CVE-2026-19216",
        "CVE-2026-120382",
        "CVE-2026-76954",
    ):
        assert cve in plugin.info["cve"]
    assert plugin.info["severity"] == "CRITICAL"
    assert "Synology" in plugin.info["name"]
    assert plugin.info["version"] == "1.2.0"


def test_version_parsing():
    assert parse_synology_dsm_version("Synology DSM 7.2.1-69057-12") == (
        7,
        2,
        1,
        69057,
        12,
        "7.2.1-69057-12",
    )
    assert parse_synology_dsm_version("DSM 7.2.2-72806 Update 9") == (
        7,
        2,
        2,
        72806,
        9,
        "7.2.2-72806-9",
    )
    assert parse_synology_dsm_version("v=7.4.1-90080") == (
        7,
        4,
        1,
        90080,
        0,
        "7.4.1-90080-0",
    )
    assert parse_synology_dsm_version("Apache/2.4.58") is None

    assert parse_synology_package_version("CMS 3.2.0-1256") == (3, 2, 0, 1256, "3.2.0-1256")
    assert parse_synology_package_version("MailPlus Server 4.0.1-21662") == (4, 0, 1, 21662, "4.0.1-21662")
    assert parse_synology_package_version("2.1.5-0743") == (2, 1, 5, 743, "2.1.5-0743")


def test_version_vulnerability_logic():
    vuln_711, reason_711 = is_synology_dsm_version_vulnerable(7, 1, 1, 42962, 9)
    assert vuln_711 is True
    assert "CVE-2026-120382" in reason_711

    safe_711, _ = is_synology_dsm_version_vulnerable(7, 1, 1, 42962, 10)
    assert safe_711 is False

    vuln_721_both, reason_721_both = is_synology_dsm_version_vulnerable(7, 2, 1, 69057, 12)
    assert vuln_721_both is True
    assert "CVE-2026-76954" in reason_721_both
    assert "CVE-2026-120382" in reason_721_both

    vuln_721_oauth, reason_721_oauth = is_synology_dsm_version_vulnerable(7, 2, 1, 69057, 13)
    assert vuln_721_oauth is True
    assert "CVE-2026-120382" in reason_721_oauth

    safe_721, _ = is_synology_dsm_version_vulnerable(7, 2, 1, 69057, 14)
    assert safe_721 is False

    vuln_722, _ = is_synology_dsm_version_vulnerable(7, 2, 2, 72806, 10)
    assert vuln_722 is True
    safe_722, _ = is_synology_dsm_version_vulnerable(7, 2, 2, 72806, 11)
    assert safe_722 is False

    vuln_732, _ = is_synology_dsm_version_vulnerable(7, 3, 2, 86009, 5)
    assert vuln_732 is True
    safe_732, _ = is_synology_dsm_version_vulnerable(7, 3, 2, 86009, 6)
    assert safe_732 is False

    vuln_741, _ = is_synology_dsm_version_vulnerable(7, 4, 1, 90080, 1)
    assert vuln_741 is True
    safe_741, _ = is_synology_dsm_version_vulnerable(7, 4, 1, 90080, 2)
    assert safe_741 is False


def test_cms_and_mailplus_vulnerability_logic():
    v_cms_2, r_cms_2 = is_synology_cms_version_vulnerable(2, 1, 5, 743, "2.1.5-0743")
    assert v_cms_2 is True
    assert "CVE-2026-18919" in r_cms_2
    assert "CVE-2026-13660" in r_cms_2

    v_cms_31, r_cms_31 = is_synology_cms_version_vulnerable(3, 1, 2, 1024, "3.1.2-1024")
    assert v_cms_31 is True
    assert "CVE-2026-19216" in r_cms_31

    v_cms_320, r_cms_320 = is_synology_cms_version_vulnerable(3, 2, 0, 1256, "3.2.0-1256")
    assert v_cms_320 is True
    assert "CVE-2026-13660" in r_cms_320

    v_cms_320_patched_auth, r_cms_320_sqli = is_synology_cms_version_vulnerable(3, 2, 0, 1257, "3.2.0-1257")
    assert v_cms_320_patched_auth is True
    assert "CVE-2026-18919" in r_cms_320_sqli

    safe_cms, _ = is_synology_cms_version_vulnerable(3, 2, 1, 1259, "3.2.1-1259")
    assert safe_cms is False

    v_mp_2_both, r_mp_2_both = is_synology_mailplus_version_vulnerable(4, 0, 0, 21656, "4.0.0-21656")
    assert v_mp_2_both is True
    assert "CVE-2026-13136" in r_mp_2_both
    assert "CVE-2025-15660" in r_mp_2_both

    v_mp_2_auth, r_mp_2_auth = is_synology_mailplus_version_vulnerable(4, 0, 1, 21662, "4.0.1-21662")
    assert v_mp_2_auth is True
    assert "CVE-2026-13136" in r_mp_2_auth

    safe_mp_2, _ = is_synology_mailplus_version_vulnerable(4, 0, 1, 21663, "4.0.1-21663")
    assert safe_mp_2 is False

    v_mp_3_both, _ = is_synology_mailplus_version_vulnerable(4, 0, 0, 31656, "4.0.0-31656")
    assert v_mp_3_both is True
    v_mp_3_auth, _ = is_synology_mailplus_version_vulnerable(4, 0, 1, 31662, "4.0.1-31662")
    assert v_mp_3_auth is True
    safe_mp_3, _ = is_synology_mailplus_version_vulnerable(4, 0, 1, 31663, "4.0.1-31663")
    assert safe_mp_3 is False


def test_evaluate_supplied_version():
    plugin = SynologyDSMAuditPlugin()
    assert plugin.evaluate_supplied_version("4.0.0-21656")["status"] == "Vulnerable"
    assert plugin.evaluate_supplied_version("4.0.1-21663")["status"] == "OK"
    assert plugin.evaluate_supplied_version("3.2.0-1256")["status"] == "Vulnerable"
    assert plugin.evaluate_supplied_version("3.2.1-1259")["status"] == "OK"
    assert plugin.evaluate_supplied_version("7.2.2-72806-9")["status"] == "Vulnerable"
    assert plugin.evaluate_supplied_version("7.2.2-72806-11")["status"] == "OK"


def test_inspect_target_port_vulnerable(mocker):
    plugin = SynologyDSMAuditPlugin()
    mocker.patch.object(
        plugin,
        "probe_http_endpoint",
        return_value={
            "port": 5000,
            "path": "/webman/index.cgi",
            "status_code": 200,
            "headers": {"server": "nginx"},
            "body_snippet": '<html><title>Synology DiskStation</title><script src="sds.js?v=7.2.2-72806-9"></script></html>',
        },
    )

    hit = plugin.inspect_target_port("10.0.0.20", 5000)
    assert hit is not None
    assert hit["service_detected"] is True
    assert hit["is_vulnerable"] is True
    assert hit["version"] == "7.2.2-72806-9"


def test_run_audit_vulnerable_and_safe(mocker):
    plugin = SynologyDSMAuditPlugin()
    plugin.discovered_ports = [5000]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 5000,
            "service_detected": True,
            "component": "Synology DSM",
            "version": "7.2.2-72806-9",
            "source": "Synology DSM /webman/index.cgi desktop portal",
            "is_vulnerable": True,
            "reason": "Affected by CVE-2026-76954",
        },
    )
    res = plugin.run_audit("10.0.0.20", [5000])
    assert res["status"] == "Vulnerable"
    assert "CVE-2026-76954" in res["proof"]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 5000,
            "service_detected": True,
            "component": "Synology DSM",
            "version": "7.2.2-72806-11",
            "source": "Synology DSM /webman/index.cgi desktop portal",
            "is_vulnerable": False,
            "reason": "Patched >= 7.2.2-72806-11",
        },
    )
    res_safe = plugin.run_audit("10.0.0.20", [5000])
    assert res_safe["status"] == "OK"
