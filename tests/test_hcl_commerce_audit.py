from unittest.mock import MagicMock, patch

from plugins.hcl_commerce.hcl_commerce_cve_2026_140900_audit import (
    HclCommerceAuditPlugin,
    is_hcl_commerce_version_vulnerable,
    parse_hcl_commerce_version,
)


def test_parse_hcl_commerce_version():
    assert parse_hcl_commerce_version("8.0.4.30") == (8, 0, 4, 30)
    assert parse_hcl_commerce_version("HCL Commerce 8.0.4.25") == (8, 0, 4, 25)
    assert parse_hcl_commerce_version("WebSphere Commerce 8.0.0.0") == (8, 0, 0, 0)
    assert parse_hcl_commerce_version("HCL Commerce 8.0.4 FP30") == (8, 0, 4, 30)
    assert parse_hcl_commerce_version("9.1.16.0") == (9, 1, 16, 0)
    assert parse_hcl_commerce_version("nginx/1.26.0") is None
    assert parse_hcl_commerce_version("") is None


def test_is_hcl_commerce_version_vulnerable():
    assert is_hcl_commerce_version_vulnerable((8, 0, 0, 0))[0] is True
    assert is_hcl_commerce_version_vulnerable((8, 0, 4, 15))[0] is True
    assert is_hcl_commerce_version_vulnerable((8, 0, 4, 30))[0] is True
    assert is_hcl_commerce_version_vulnerable((8, 0, 4, 31))[0] is False
    assert is_hcl_commerce_version_vulnerable((9, 1, 16, 0))[0] is False
    assert is_hcl_commerce_version_vulnerable((7, 0, 0, 9))[0] is False


def test_hcl_commerce_run_audit_supplied_and_probe():
    res_vuln = HclCommerceAuditPlugin(
        "https://store.example.local", {"hcl_commerce_version": "8.0.4.30"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-140900"]
    assert res_vuln["cvss"] == 9.8

    res_ok = HclCommerceAuditPlugin(
        "https://store.example.local", {"hcl_commerce_version": "8.0.4.31"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("X-HCL-Commerce-Version", "8.0.4.20")]
    mock_resp.read.return_value = b"<html>HCL Commerce Storefront</html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = HclCommerceAuditPlugin("https://store.example.local").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "8.0.4.20"
