from unittest.mock import MagicMock, patch

from plugins.shibboleth_sp.shibboleth_sp_cve_2026_145755_audit import (
    ShibbolethSPAuditPlugin,
    is_shibboleth_version_vulnerable,
    parse_shibboleth_version,
)


def test_parse_shibboleth_version():
    assert parse_shibboleth_version("OpenSAML/3.3.1") == ("opensaml", (3, 3, 1))
    assert parse_shibboleth_version("libopensaml 3.3.2") == ("opensaml", (3, 3, 2))
    assert parse_shibboleth_version('<Version opensaml="3.3.1">3.6.0</Version>') == ("opensaml", (3, 3, 1))
    assert parse_shibboleth_version("Shibboleth/3.6.0") == ("shibboleth_sp", (3, 6, 0))
    assert parse_shibboleth_version("Shibboleth SP 3.6.1") == ("shibboleth_sp", (3, 6, 1))
    assert parse_shibboleth_version("3.6.0") == ("shibboleth_sp", (3, 6, 0))
    assert parse_shibboleth_version("3.3.2", default_component="opensaml") == ("opensaml", (3, 3, 2))
    assert parse_shibboleth_version("") is None


def test_is_shibboleth_version_vulnerable():
    assert is_shibboleth_version_vulnerable((3, 3, 1), component="opensaml") == (True, "3.3.2")
    assert is_shibboleth_version_vulnerable((3, 3, 2), component="opensaml") == (False, "3.3.2")
    assert is_shibboleth_version_vulnerable((3, 4, 0), component="opensaml") == (False, "3.3.2")

    assert is_shibboleth_version_vulnerable((3, 6, 0), component="shibboleth_sp") == (True, "3.6.1")
    assert is_shibboleth_version_vulnerable((3, 6, 1), component="shibboleth_sp") == (False, "3.6.1")
    assert is_shibboleth_version_vulnerable((4, 0, 0), component="shibboleth_sp") == (False, "3.6.1")


def test_shibboleth_run_audit_supplied_version():
    res_sp_vuln = ShibbolethSPAuditPlugin(
        "https://sp.example.local", {"shibboleth_version": "3.6.0"}
    ).run_audit()
    assert res_sp_vuln["status"] == "Vulnerable"
    assert res_sp_vuln["cve"] == ["CVE-2026-145755"]
    assert res_sp_vuln["cvss"] == 9.1
    assert res_sp_vuln["component"] == "shibboleth_sp"
    assert res_sp_vuln["fixed_version"] == "3.6.1"

    res_sp_ok = ShibbolethSPAuditPlugin(
        "https://sp.example.local", {"shibboleth_version": "3.6.1"}
    ).run_audit()
    assert res_sp_ok["status"] == "OK"

    res_saml_vuln = ShibbolethSPAuditPlugin(
        "https://sp.example.local", {"shibboleth_version": "OpenSAML/3.3.1"}
    ).run_audit()
    assert res_saml_vuln["status"] == "Vulnerable"
    assert res_saml_vuln["component"] == "opensaml"
    assert res_saml_vuln["fixed_version"] == "3.3.2"

    res_saml_ok = ShibbolethSPAuditPlugin(
        "https://sp.example.local", {"opensaml_version": "3.3.2"}
    ).run_audit()
    assert res_saml_ok["status"] == "OK"
    assert res_saml_ok["component"] == "opensaml"

    res_bad = ShibbolethSPAuditPlugin(
        "https://sp.example.local", {"shibboleth_version": "invalid"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_shibboleth_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Server", "Apache/2.4")]
    mock_resp.read.return_value = (
        b"<StatusHandler><Shibboleth><Version>3.6.0</Version></Shibboleth></StatusHandler>"
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ShibbolethSPAuditPlugin("https://sp.example.local").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "3.6.0"
        assert res["fixed_version"] == "3.6.1"
