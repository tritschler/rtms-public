from unittest.mock import MagicMock, patch

from plugins.fortiauthenticator.fortiauthenticator_cve_2026_149138_audit import (
    FortiAuthenticatorAuditPlugin,
    is_fortiauthenticator_version_vulnerable,
    parse_fortiauthenticator_version,
)


def test_parse_fortiauthenticator_version():
    assert parse_fortiauthenticator_version("8.0.4") == (8, 0, 4)
    assert parse_fortiauthenticator_version("FortiAuthenticator v6.6.11-build1420") == (6, 6, 11)
    assert parse_fortiauthenticator_version("FortiAuthenticator-VM 8.0.2") == (8, 0, 2)
    assert parse_fortiauthenticator_version('"version": "v6.6.10"') == (6, 6, 10)
    assert parse_fortiauthenticator_version("nginx/1.26.0") is None
    assert parse_fortiauthenticator_version("") is None


def test_is_fortiauthenticator_version_vulnerable():
    for ver, expected_fix in [
        ((6, 6, 0), "6.6.12"),
        ((6, 6, 11), "6.6.12"),
        ((8, 0, 0), "8.0.5"),
        ((8, 0, 4), "8.0.5"),
    ]:
        vuln, fixed, _ = is_fortiauthenticator_version_vulnerable(ver)
        assert vuln is True
        assert fixed == expected_fix

    for safe_ver in [(6, 5, 9), (6, 6, 12), (7, 0, 0), (8, 0, 5), (8, 1, 0)]:
        vuln, _, _ = is_fortiauthenticator_version_vulnerable(safe_ver)
        assert vuln is False


def test_fortiauthenticator_run_audit_supplied_and_probe():
    res_vuln = FortiAuthenticatorAuditPlugin(
        "https://iam.example.local", {"fortiauthenticator_version": "8.0.4"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-149138"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "8.0.5"

    res_ok = FortiAuthenticatorAuditPlugin(
        "https://iam.example.local", {"fortiauthenticator_version": "8.0.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "FortiAuthenticator")]
    mock_resp.read.return_value = b"<title>FortiAuthenticator v6.6.11</title>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = FortiAuthenticatorAuditPlugin("https://iam.example.local").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "6.6.11"
        assert res_probe["fixed_version"] == "6.6.12"
