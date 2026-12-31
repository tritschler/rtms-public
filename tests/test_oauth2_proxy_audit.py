from unittest.mock import MagicMock, patch

from plugins.oauth2_proxy.oauth2_proxy_cve_2026_162896_audit import (
    OAuth2ProxyComplianceAuditPlugin,
    evaluate_oauth2_proxy_version,
    parse_oauth2_proxy_version,
)


def test_parse_oauth2_proxy_version():
    assert parse_oauth2_proxy_version("7.15.4") == (7, 15, 4)
    assert parse_oauth2_proxy_version("v7.15.5") == (7, 15, 5)
    assert parse_oauth2_proxy_version("quay.io/oauth2-proxy/oauth2-proxy:v7.14.2") == (7, 14, 2)
    assert parse_oauth2_proxy_version('{"service": "oauth2-proxy", "version": "v7.15.4"}') == (
        7,
        15,
        4,
    )
    assert parse_oauth2_proxy_version("") is None


def test_evaluate_oauth2_proxy_version():
    assert evaluate_oauth2_proxy_version(7, 5, 0)[0] is False
    assert evaluate_oauth2_proxy_version(7, 5, 1)[0] is True
    assert evaluate_oauth2_proxy_version(7, 15, 4)[0] is True
    assert evaluate_oauth2_proxy_version(7, 15, 5)[0] is False


def test_oauth2_proxy_run_audit_and_local_scan(tmp_path):
    res_vuln = OAuth2ProxyComplianceAuditPlugin(
        "auth.example.com", {"version": "7.15.4"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-162896"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "7.15.5"

    res_ok = OAuth2ProxyComplianceAuditPlugin(
        "auth.example.com", {"version": "7.15.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  oauth2-proxy:\n    image: quay.io/oauth2-proxy/oauth2-proxy:v7.15.3\n"
        "    command:\n      - --skip-auth-route=^/public/.*\n",
        encoding="utf-8",
    )
    res_dir = OAuth2ProxyComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "7.15.3"
    assert res_dir["config_indicators"]["skip_auth_rules_configured"] == "true"


def test_oauth2_proxy_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "oauth2-proxy/7.15.4"}
    mock_resp.read.return_value = b"OK"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OAuth2ProxyComplianceAuditPlugin("auth.example.com", {"port": 4180}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "7.15.4"
    assert res["fixed_version"] == "7.15.5"
