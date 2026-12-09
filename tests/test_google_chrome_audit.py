"""
test_google_chrome_audit.py - Unit tests for Google Chrome / Headless Chromium Version Compliance Audit
(90 Critical CVEs across < 159.0.8154.58, < 158.0.8127.107, < 158.0.8127.88,
< 158.0.8127.36, and < 157.0.8103.78).
"""

from plugins.google_chrome.google_chrome_cve_2026_126885_audit import (
    CHROME_158_107_CVES,
    CHROME_159_58_CVES,
    GoogleChromeAuditPlugin,
    parse_chrome_version,
    is_chrome_version_vulnerable,
)


def test_plugin_metadata():
    plugin = GoogleChromeAuditPlugin()
    assert plugin.info["cve"] == "CVE-2026-126885"
    assert plugin.info["severity"] == "CRITICAL"
    assert "Chrome" in plugin.info["name"]
    assert plugin.info["version"] == "1.3.0"
    assert len(CHROME_158_107_CVES) == 40
    assert len(CHROME_159_58_CVES) == 31


def test_version_parsing():
    cdp_json = '{"Browser": "HeadlessChrome/157.0.8103.50", "Protocol-Version": "1.3"}'
    assert parse_chrome_version(cdp_json) == (157, 0, 8103, 50, "157.0.8103.50")

    selenium_json = '{"value": {"nodes": [{"stereotypes": [{"capabilities": {"browserVersion": "159.0.8154.58"}}]}]}}'
    assert parse_chrome_version(selenium_json) == (159, 0, 8154, 58, "159.0.8154.58")
    assert parse_chrome_version("nginx/1.26.0") is None


def test_version_vulnerability_logic():
    vuln_157, reason_157 = is_chrome_version_vulnerable(157, 0, 8103, 50)
    assert vuln_157 is True
    assert "CVE-2026-126885" in reason_157
    assert "CVE-2026-131088" in reason_157
    assert "CVE-2026-134401" in reason_157
    assert "CVE-2026-148058" in reason_157

    vuln_158_old, reason_158 = is_chrome_version_vulnerable(158, 0, 8127, 10)
    assert vuln_158_old is True
    assert "CVE-2026-131088" in reason_158
    assert "CVE-2026-130910" in reason_158
    assert "CVE-2026-134401" in reason_158

    vuln_158_36, reason_158_36 = is_chrome_version_vulnerable(158, 0, 8127, 36)
    assert vuln_158_36 is True
    assert "CVE-2026-134401" in reason_158_36

    vuln_158_88, reason_158_88 = is_chrome_version_vulnerable(158, 0, 8127, 88)
    assert vuln_158_88 is True
    assert "158.0.8127.107" in reason_158_88
    assert "CVE-2026-141685" in reason_158_88

    vuln_158_107, reason_158_107 = is_chrome_version_vulnerable(158, 0, 8127, 107)
    assert vuln_158_107 is True
    assert "159.0.8154.58" in reason_158_107
    assert "CVE-2026-148058" in reason_158_107

    vuln_159_old, reason_159_old = is_chrome_version_vulnerable(159, 0, 8154, 57)
    assert vuln_159_old is True
    assert "159.0.8154.58" in reason_159_old

    safe, reason_safe = is_chrome_version_vulnerable(159, 0, 8154, 58)
    assert safe is False
    assert "159.0.8154.58" in reason_safe


def test_run_audit_vulnerable_and_safe(mocker):
    plugin = GoogleChromeAuditPlugin()
    plugin.discovered_ports = [9222]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 9222,
            "service_detected": True,
            "version": "158.0.8127.100",
            "source": "Chrome DevTools Protocol /json/version",
            "is_vulnerable": True,
            "reason": "Affected by CVE-2026-141685..CVE-2026-141908 and CVE-2026-147870..CVE-2026-148121",
        },
    )
    res = plugin.run_audit("10.0.0.92", [9222])
    assert res["status"] == "Vulnerable"
    assert "158.0.8127.100" in res["proof"]

    mocker.patch.object(
        plugin,
        "inspect_target_port",
        return_value={
            "port": 9222,
            "service_detected": True,
            "version": "159.0.8154.58",
            "source": "Chrome DevTools Protocol /json/version",
            "is_vulnerable": False,
            "reason": "Patched >= 159.0.8154.58",
        },
    )
    res_safe = plugin.run_audit("10.0.0.92", [9222])
    assert res_safe["status"] == "OK"
