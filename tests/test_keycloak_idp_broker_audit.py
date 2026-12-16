from plugins.keycloak_idp_broker.keycloak_idp_broker_cve_2026_127227_audit import (
    KeycloakIdpBrokerAuditPlugin,
    is_keycloak_version_vulnerable,
    parse_keycloak_version,
)


def test_parse_keycloak_version():
    assert parse_keycloak_version("26.4.0") == (26, 4, 0)
    assert parse_keycloak_version("26.4") == (26, 4, 0)
    assert parse_keycloak_version("RH-SSO 7.6") == (7, 6, 0)
    assert parse_keycloak_version('/resources/26.4.2/common/keycloak/patternfly.css') == (26, 4, 2)
    assert parse_keycloak_version('{"version": "26.5.0"}') == (26, 5, 0)
    assert parse_keycloak_version("") is None


def test_is_keycloak_version_vulnerable():
    assert is_keycloak_version_vulnerable((26, 4, 0))[0] is True
    assert is_keycloak_version_vulnerable((7, 6, 0))[0] is True
    assert is_keycloak_version_vulnerable((26, 5, 0))[0] is False
    assert is_keycloak_version_vulnerable((26, 4, 2), fixed_override=(26, 4, 5))[0] is True
    assert is_keycloak_version_vulnerable((26, 4, 5), fixed_override=(26, 4, 5))[0] is False


def test_keycloak_idp_broker_run_audit():
    res_vuln = KeycloakIdpBrokerAuditPlugin("https://sso.example.local", {"keycloak_version": "26.4.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-127227"]
    assert res_vuln["cvss"] == 9.6

    res_rhsso = KeycloakIdpBrokerAuditPlugin("https://sso.example.local", {"keycloak_version": "RH-SSO 7.6"}).run_audit()
    assert res_rhsso["status"] == "Vulnerable"
    assert res_rhsso["cve"] == ["CVE-2026-127227"]

    res_override_ok = KeycloakIdpBrokerAuditPlugin(
        "https://sso.example.local",
        {"keycloak_version": "26.4.5", "fixed_version": "26.4.5"},
    ).run_audit()
    assert res_override_ok["status"] == "OK"
    assert res_override_ok["severity"] == "NONE"

    res_ok = KeycloakIdpBrokerAuditPlugin("https://sso.example.local", {"keycloak_version": "26.5.0"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = KeycloakIdpBrokerAuditPlugin("https://sso.example.local", {"keycloak_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
