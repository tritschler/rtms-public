"""
test_joomla_audit.py - Unit tests for Joomla! CMS Multi-CVE Version Compliance Audit
(CVE-2026-129393, CVE-2026-123214, CVE-2026-126045, CVE-2026-127297).
"""

from plugins.joomla.joomla_cve_2026_129393_audit import (
    JoomlaAuditPlugin,
    parse_joomla_version,
    is_joomla_version_vulnerable,
)


def test_plugin_metadata():
    plugin = JoomlaAuditPlugin()
    assert "CVE-2026-133347" in plugin.info["cve"]
    assert "CVE-2026-129393" in plugin.info["cve"]
    assert plugin.info["severity"] == "CRITICAL"
    assert "Joomla" in plugin.info["name"]
    assert plugin.info["version"] == "1.1.0"


def test_version_parsing():
    xml_manifest = """<?xml version="1.0" encoding="UTF-8"?>
    <extension version="5.4" type="file" method="upgrade">
        <name>files_joomla</name>
        <version>5.4.11</version>
    </extension>"""
    assert parse_joomla_version(xml_manifest) == (5, 4, 11, "5.4.11")

    html_gen = '<meta name="generator" content="Joomla! - Open Source Content Management - Version 6.2.1" />'
    assert parse_joomla_version(html_gen) == (6, 2, 1, "6.2.1")
    assert parse_joomla_version("nginx/1.26.0") is None


def test_version_vulnerability_logic():
    vuln_510, reason_510 = is_joomla_version_vulnerable(5, 4, 10)
    assert vuln_510 is True
    assert "CVE-2026-133347" in reason_510
    assert "CVE-2026-129393" in reason_510
    assert "CVE-2026-123214" in reason_510
    assert "CVE-2026-126045" in reason_510
    assert "CVE-2026-127297" in reason_510

    vuln_511, reason_511 = is_joomla_version_vulnerable(5, 4, 11)
    assert vuln_511 is True
    assert "CVE-2026-133347" in reason_511

    safe_512, _ = is_joomla_version_vulnerable(5, 4, 12)
    assert safe_512 is False

    vuln_620, reason_620 = is_joomla_version_vulnerable(6, 2, 0)
    assert vuln_620 is True
    assert "CVE-2026-133347" in reason_620
    assert "CVE-2026-129393" in reason_620

    vuln_621, reason_621 = is_joomla_version_vulnerable(6, 2, 1)
    assert vuln_621 is True
    assert "CVE-2026-133347" in reason_621

    safe_622, _ = is_joomla_version_vulnerable(6, 2, 2)
    assert safe_622 is False

    vuln_15, reason_15 = is_joomla_version_vulnerable(1, 5, 26)
    assert vuln_15 is True
    assert "CVE-2026-133347" in reason_15

    vuln_3, reason_3 = is_joomla_version_vulnerable(3, 10, 12)
    assert vuln_3 is True
    assert "CVE-2026-133347" in reason_3
    assert "CVE-2026-126045" in reason_3
    assert "CVE-2026-127297" in reason_3


def test_run_audit_vulnerable_and_safe(mocker):
    plugin = JoomlaAuditPlugin()
    plugin.discovered_ports = [443]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 443,
            "service_detected": True,
            "version": "5.4.10",
            "source": "Joomla! Core XML manifest (/administrator/manifests/files/joomla.xml)",
            "is_vulnerable": True,
            "reason": "Affected by CVE-2026-129393",
        },
    )
    res = plugin.run_audit("10.0.0.50", [443])
    assert res["status"] == "Vulnerable"
    assert "5.4.10" in res["proof"]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 443,
            "service_detected": True,
            "version": "5.4.12",
            "source": "Joomla! Core XML manifest (/administrator/manifests/files/joomla.xml)",
            "is_vulnerable": False,
            "reason": "Patched >= 5.4.12",
        },
    )
    res_safe = plugin.run_audit("10.0.0.50", [443])
    assert res_safe["status"] == "OK"
