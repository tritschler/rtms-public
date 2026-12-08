from pathlib import Path

from plugins.sap_cloud_sdk_js.sap_cloud_sdk_js_cve_2026_120166_audit import (
    SapCloudSdkJsAuditPlugin,
    is_sap_cloud_sdk_vulnerable,
    parse_sap_cloud_sdk_version,
)


def test_parse_sap_cloud_sdk_version():
    assert parse_sap_cloud_sdk_version("4.9.1") == (4, 9, 1)
    assert parse_sap_cloud_sdk_version("^1.41.0") == (1, 41, 0)
    assert parse_sap_cloud_sdk_version("@sap-cloud-sdk/openapi-generator@4.8.0") == (4, 8, 0)
    assert (
        parse_sap_cloud_sdk_version(
            '{"devDependencies":{"@sap-cloud-sdk/openapi-generator":"^4.9.1"}}'
        )
        == (4, 9, 1)
    )
    assert parse_sap_cloud_sdk_version("") is None


def test_is_sap_cloud_sdk_vulnerable():
    assert is_sap_cloud_sdk_vulnerable((1, 40, 9))[0] is False
    assert is_sap_cloud_sdk_vulnerable((1, 41, 0))[0] is True
    assert is_sap_cloud_sdk_vulnerable((4, 9, 1))[0] is True
    assert is_sap_cloud_sdk_vulnerable((4, 9, 2))[0] is False
    assert is_sap_cloud_sdk_vulnerable((5, 0, 0))[0] is False


def test_sap_cloud_sdk_run_audit_supplied_and_manifest(tmp_path: Path):
    res_vuln = SapCloudSdkJsAuditPlugin(
        "build-host", {"sdk_version": "4.9.1"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-120166"]
    assert res_vuln["cvss"] == 9.6
    assert res_vuln["fixed_version"] == "4.9.2"

    res_ok = SapCloudSdkJsAuditPlugin(
        "build-host", {"sdk_version": "4.9.2"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
        '{"name":"demo","devDependencies":{"@sap-cloud-sdk/openapi-generator":"^4.8.3"}}',
        encoding="utf-8",
    )
    res_dir = SapCloudSdkJsAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "4.8.3"
