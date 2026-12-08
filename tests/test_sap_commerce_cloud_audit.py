from unittest.mock import MagicMock, patch

from plugins.sap_commerce_cloud.sap_commerce_cloud_cve_2026_120171_audit import (
    SapCommerceCloudAuditPlugin,
    is_sap_commerce_version_vulnerable,
    parse_sap_commerce_version,
)


def test_parse_sap_commerce_version():
    assert parse_sap_commerce_version("COM_CLOUD 2211-JDK21") == (2211, None, True)
    assert parse_sap_commerce_version("COM_CLOUD 2211.35-JDK21") == (2211, 35, True)
    assert parse_sap_commerce_version("2211.36-JDK21") == (2211, 36, True)
    assert parse_sap_commerce_version("SAP Commerce Cloud 2211-JDK21") == (2211, None, True)
    assert parse_sap_commerce_version("2205.20") == (2205, 20, False)
    assert parse_sap_commerce_version("") is None


def test_is_sap_commerce_version_vulnerable():
    assert is_sap_commerce_version_vulnerable(2211, None, True)[0] is True
    assert is_sap_commerce_version_vulnerable(2211, 35, True)[0] is True
    assert is_sap_commerce_version_vulnerable(2211, 36, True)[0] is False
    assert is_sap_commerce_version_vulnerable(2205, 20, False)[0] is False


def test_sap_commerce_run_audit_supplied_and_probe():
    res_vuln = SapCommerceCloudAuditPlugin(
        "https://commerce.example.local", {"commerce_version": "COM_CLOUD 2211-JDK21"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-120171"]
    assert res_vuln["cvss"] == 10.0

    res_ok = SapCommerceCloudAuditPlugin(
        "https://commerce.example.local", {"commerce_version": "COM_CLOUD 2211.36-JDK21"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("X-Powered-By", "SAP Commerce Cloud 2211.30-JDK21")]
    mock_resp.read.return_value = b"<html>SAP Commerce yForms</html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res_probe = SapCommerceCloudAuditPlugin("https://commerce.example.local").run_audit()
        assert res_probe["status"] == "Vulnerable"
        assert res_probe["detected_version"] == "COM_CLOUD 2211.30-JDK21"
