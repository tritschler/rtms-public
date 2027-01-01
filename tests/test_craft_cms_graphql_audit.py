from unittest.mock import MagicMock, patch

from plugins.craft_cms_graphql.craft_cms_graphql_cve_2026_163604_audit import (
    CraftCmsGraphQLComplianceAuditPlugin,
    evaluate_craft_cms_version,
    parse_craft_cms_version,
)


def test_parse_craft_cms_version():
    assert parse_craft_cms_version("5.12.8") == (5, 12, 8, "")
    assert parse_craft_cms_version("6.0.0-beta.6") == (6, 0, 0, "beta.6")
    assert parse_craft_cms_version("X-Powered-By: Craft CMS 5.12.9") == (5, 12, 9, "")
    assert parse_craft_cms_version(
        '{"packages": [{"name": "craftcms/cms", "version": "6.0.0-beta.6"}]}'
    ) == (6, 0, 0, "beta.6")
    assert parse_craft_cms_version("") is None


def test_evaluate_craft_cms_version():
    assert evaluate_craft_cms_version(4, 18, 9)[0] is False
    assert evaluate_craft_cms_version(5, 0, 0)[0] is True
    assert evaluate_craft_cms_version(5, 12, 8)[0] is True
    assert evaluate_craft_cms_version(5, 12, 9)[0] is False
    assert evaluate_craft_cms_version(6, 0, 0, "beta.6")[0] is True
    assert evaluate_craft_cms_version(6, 0, 0, "beta.7")[0] is False
    assert evaluate_craft_cms_version(6, 0, 0, "")[0] is False


def test_craft_cms_run_audit_and_local_scan(tmp_path):
    res_vuln = CraftCmsGraphQLComplianceAuditPlugin(
        "cms.example.com", {"version": "5.12.8"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-163604"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "5.12.9"

    res_beta = CraftCmsGraphQLComplianceAuditPlugin(
        "cms.example.com", {"version": "6.0.0-beta.6"}
    ).run_audit()
    assert res_beta["status"] == "Vulnerable"
    assert res_beta["fixed_version"] == "6.0.0-beta.7"

    res_ok = CraftCmsGraphQLComplianceAuditPlugin(
        "cms.example.com", {"version": "5.12.9"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "composer.lock").write_text(
        '{"packages": [{"name": "craftcms/cms", "version": "5.12.8"}]}',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("CRAFT_DEV_MODE=false\n", encoding="utf-8")
    res_dir = CraftCmsGraphQLComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "5.12.8"
    assert res_dir["config_indicators"]["dev_mode_disabled"] == "true"


def test_craft_cms_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"X-Powered-By": "Craft CMS 5.12.8"}
    mock_resp.read.return_value = b"<html><meta name='generator' content='Craft CMS 5.12.8'></html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = CraftCmsGraphQLComplianceAuditPlugin("cms.example.com", {"port": 443}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "5.12.8"
    assert res["fixed_version"] == "5.12.9"
