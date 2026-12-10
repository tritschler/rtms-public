from unittest.mock import MagicMock, patch

from plugins.fortiweb.fortiweb_cve_2026_142383_audit import (
    FortiWebAuditPlugin,
    is_fortiweb_version_vulnerable,
    parse_fortiweb_version,
)


def test_parse_fortiweb_version():
    assert parse_fortiweb_version("8.0.5") == (8, 0, 5)
    assert parse_fortiweb_version("FortiWeb-VM v7.6.9-build1234") == (7, 6, 9)
    assert parse_fortiweb_version("FortiWeb 7.4.12") == (7, 4, 12)
    assert parse_fortiweb_version('"version": "v7.2.12"') == (7, 2, 12)
    assert parse_fortiweb_version("Apache/2.4.62") is None
    assert parse_fortiweb_version("") is None


def test_is_fortiweb_version_vulnerable():
    for ver, expected_fix in [
        ((7, 2, 12), "7.2.13"),
        ((7, 4, 10), "7.4.13"),
        ((7, 4, 12), "7.4.13"),
        ((7, 6, 5), "7.6.10"),
        ((7, 6, 9), "7.6.10"),
        ((8, 0, 2), "8.0.6"),
        ((8, 0, 5), "8.0.6"),
    ]:
        vuln, fixed, _ = is_fortiweb_version_vulnerable(ver)
        assert vuln is True
        assert fixed == expected_fix

    for safe_ver in [(7, 2, 11), (7, 2, 13), (7, 4, 9), (7, 4, 13), (7, 6, 4), (7, 6, 10), (8, 0, 1), (8, 0, 6)]:
        vuln, _, _ = is_fortiweb_version_vulnerable(safe_ver)
        assert vuln is False


def test_fortiweb_run_audit_supplied_and_probe():
    res_vuln = FortiWebAuditPlugin(
        "https://waf.example.local:8443", {"fortiweb_version": "8.0.5"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-142383"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "8.0.6"

    res_ok = FortiWebAuditPlugin(
        "https://waf.example.local:8443", {"fortiweb_version": "8.0.6"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "FortiWeb")]
    mock_resp.read.return_value = b"<title>FortiWeb v7.6.8 Login</title>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = FortiWebAuditPlugin("https://waf.example.local:8443").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "7.6.8"
        assert res_probe["fixed_version"] == "7.6.10"
