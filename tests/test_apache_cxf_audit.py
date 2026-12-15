import json
import zipfile
from unittest.mock import MagicMock, patch

from plugins.apache_cxf.apache_cxf_cve_2026_135912_audit import (
    APACHE_CXF_CVES,
    ApacheCXFAuditPlugin,
    extract_cxf_from_sbom_data,
    is_apache_cxf_version_vulnerable,
    parse_apache_cxf_version,
    scan_java_archive_readonly,
)


def test_parse_apache_cxf_version():
    assert parse_apache_cxf_version("4.2.4") == (4, 2, 4, ())
    assert parse_apache_cxf_version("Apache CXF 4.1.9") == (4, 1, 9, ())
    assert parse_apache_cxf_version("<cxf.version>3.6.13</cxf.version>") == (3, 6, 13, ())
    assert parse_apache_cxf_version("<version-org.apache.cxf>3.3.5</version-org.apache.cxf>") == (
        3,
        3,
        5,
        (),
    )
    assert parse_apache_cxf_version("<org.apache.cxf.version>4.0.4</org.apache.cxf.version>") == (
        4,
        0,
        4,
        (),
    )
    assert parse_apache_cxf_version("<version.cxf>4.2.4</version.cxf>") == (4, 2, 4, ())
    assert parse_apache_cxf_version(
        "implementation 'org.apache.cxf:cxf-rt-transports-jms:4.2.5'"
    ) == (4, 2, 5, ())
    assert parse_apache_cxf_version("4.2.5-SNAPSHOT") == (4, 2, 5, ("snapshot",))
    assert parse_apache_cxf_version("not-a-version") is None
    assert parse_apache_cxf_version("") is None


def test_is_apache_cxf_version_vulnerable():
    # Branch < 3.6.14
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("3.6.13"))[:2] == (
        True,
        "3.6.14",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("3.5.9"))[:2] == (
        True,
        "3.6.14",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("3.6.14"))[0] is False

    # Branch 4.0.0 .. < 4.1.10
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.0.0"))[:2] == (
        True,
        "4.1.10",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.1.9"))[:2] == (
        True,
        "4.1.10",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.1.10"))[0] is False

    # Branch 4.2.0 .. < 4.2.5
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.2.0"))[:2] == (
        True,
        "4.2.5",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.2.4"))[:2] == (
        True,
        "4.2.5",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.2.5-SNAPSHOT"))[:2] == (
        True,
        "4.2.5",
    )
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.2.5"))[0] is False
    assert is_apache_cxf_version_vulnerable(parse_apache_cxf_version("4.3.0"))[0] is False


def test_apache_cxf_run_audit_supplied_and_local_dir(tmp_path):
    assert APACHE_CXF_CVES == ["CVE-2026-135912"]

    res_vuln = ApacheCXFAuditPlugin("cxf.example.local", {"cxf_version": "4.2.4"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-135912"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "4.2.5"
    assert res_vuln["jms_transport_detected"] is None

    res_ok = ApacheCXFAuditPlugin("cxf.example.local", {"cxf_version": "4.1.10"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = ApacheCXFAuditPlugin("cxf.example.local", {"cxf_version": "unknown"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    # Local Maven pom.xml scan without JMS artifact
    pom_dir = tmp_path / "maven_app"
    pom_dir.mkdir()
    (pom_dir / "pom.xml").write_text(
        "<project><properties><cxf.version>3.6.12</cxf.version></properties></project>",
        encoding="utf-8",
    )
    res_pom = ApacheCXFAuditPlugin(str(pom_dir)).run_audit()
    assert res_pom["status"] == "Vulnerable"
    assert res_pom["detected_version"] == "3.6.12"
    assert res_pom["fixed_version"] == "3.6.14"
    assert res_pom["jms_transport_detected"] is False

    # Same Maven project with require_jms=True -> OK (no JMS transport artifact)
    res_pom_req = ApacheCXFAuditPlugin(str(pom_dir), {"require_jms": True}).run_audit()
    assert res_pom_req["status"] == "OK"
    assert res_pom_req["jms_transport_detected"] is False

    # Local JAR filename scan in WEB-INF/lib with patched JMS JAR
    war_dir = tmp_path / "war_app"
    lib_dir = war_dir / "WEB-INF" / "lib"
    lib_dir.mkdir(parents=True)
    (lib_dir / "cxf-rt-transports-jms-4.2.5.jar").write_text("", encoding="utf-8")
    res_jar = ApacheCXFAuditPlugin(str(war_dir)).run_audit()
    assert res_jar["status"] == "OK"
    assert res_jar["detected_version"] == "4.2.5"
    assert res_jar["jms_transport_detected"] is True


def test_apache_cxf_readonly_archive_inspection(tmp_path):
    # 1. Spring Boot fat-JAR containing vulnerable cxf-rt-transports-jms
    fat_jar = tmp_path / "service-app.jar"
    with zipfile.ZipFile(fat_jar, "w") as zf:
        zf.writestr("BOOT-INF/lib/cxf-core-4.2.4.jar", b"")
        zf.writestr("BOOT-INF/lib/cxf-rt-transports-jms-4.2.4.jar", b"")

    ver, has_jms, _ = scan_java_archive_readonly(str(fat_jar))
    assert ver == (4, 2, 4, ())
    assert has_jms is True

    res_fat = ApacheCXFAuditPlugin(str(fat_jar), {"require_jms": True}).run_audit()
    assert res_fat["status"] == "Vulnerable"
    assert res_fat["detected_version"] == "4.2.4"
    assert res_fat["jms_transport_detected"] is True
    assert res_fat["fixed_version"] == "4.2.5"

    # 2. WAR containing cxf-core only (no JMS transport)
    war_file = tmp_path / "rest-only.war"
    with zipfile.ZipFile(war_file, "w") as zf:
        zf.writestr("WEB-INF/lib/cxf-core-4.1.9.jar", b"")

    res_war_default = ApacheCXFAuditPlugin(str(war_file)).run_audit()
    assert res_war_default["status"] == "Vulnerable"
    assert res_war_default["jms_transport_detected"] is False

    res_war_req_jms = ApacheCXFAuditPlugin(str(war_file), {"require_jms": True}).run_audit()
    assert res_war_req_jms["status"] == "OK"
    assert res_war_req_jms["jms_transport_detected"] is False

    # 3. Shaded JAR with META-INF/maven/org.apache.cxf/cxf-rt-transports-jms/pom.properties
    shaded_jar = tmp_path / "shaded-worker.jar"
    with zipfile.ZipFile(shaded_jar, "w") as zf:
        zf.writestr(
            "META-INF/maven/org.apache.cxf/cxf-rt-transports-jms/pom.properties",
            "groupId=org.apache.cxf\nartifactId=cxf-rt-transports-jms\nversion=3.6.13\n",
        )
    res_shaded = ApacheCXFAuditPlugin(str(shaded_jar)).run_audit()
    assert res_shaded["status"] == "Vulnerable"
    assert res_shaded["detected_version"] == "3.6.13"
    assert res_shaded["fixed_version"] == "3.6.14"
    assert res_shaded["jms_transport_detected"] is True


def test_apache_cxf_sbom_cyclonedx_and_spdx(tmp_path):
    # CycloneDX with cxf-rt-transports-jms
    cdx_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "group": "org.apache.cxf",
                "name": "cxf-core",
                "version": "4.1.9",
                "purl": "pkg:maven/org.apache.cxf/cxf-core@4.1.9",
            },
            {
                "group": "org.apache.cxf",
                "name": "cxf-rt-transports-jms",
                "version": "4.1.9",
                "purl": "pkg:maven/org.apache.cxf/cxf-rt-transports-jms@4.1.9",
            },
        ],
    }
    ver_cdx, jms_cdx, _ = extract_cxf_from_sbom_data(cdx_data)
    assert ver_cdx == (4, 1, 9, ())
    assert jms_cdx is True

    cdx_file = tmp_path / "sbom.cdx.json"
    cdx_file.write_text(json.dumps(cdx_data), encoding="utf-8")
    res_cdx = ApacheCXFAuditPlugin(str(cdx_file), {"require_jms": True}).run_audit()
    assert res_cdx["status"] == "Vulnerable"
    assert res_cdx["detected_version"] == "4.1.9"
    assert res_cdx["jms_transport_detected"] is True

    # SPDX without cxf-rt-transports-jms
    spdx_data = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": "org.apache.cxf:cxf-rt-rs-client",
                "versionInfo": "4.2.4",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:maven/org.apache.cxf/cxf-rt-rs-client@4.2.4",
                    }
                ],
            }
        ],
    }
    spdx_file = tmp_path / "sbom.spdx.json"
    spdx_file.write_text(json.dumps(spdx_data), encoding="utf-8")
    res_spdx = ApacheCXFAuditPlugin(str(spdx_file), {"require_jms": True}).run_audit()
    assert res_spdx["status"] == "OK"
    assert res_spdx["detected_version"] == "4.2.4"
    assert res_spdx["jms_transport_detected"] is False


def test_apache_cxf_recursive_multi_app_scan(tmp_path):
    # App 1 (sorts first alphabetically): patched 4.2.5 fat-JAR
    app1_dir = tmp_path / "app1_patched" / "releases"
    app1_dir.mkdir(parents=True)
    with zipfile.ZipFile(app1_dir / "service-a.jar", "w") as zf:
        zf.writestr("BOOT-INF/lib/cxf-rt-transports-jms-4.2.5.jar", b"")

    # App 2 (deeper nested): vulnerable 4.2.4 WAR with JMS transport
    app2_dir = tmp_path / "tomcat" / "webapps"
    app2_dir.mkdir(parents=True)
    with zipfile.ZipFile(app2_dir / "legacy-soap.war", "w") as zf:
        zf.writestr("WEB-INF/lib/cxf-core-4.2.4.jar", b"")
        zf.writestr("WEB-INF/lib/cxf-rt-transports-jms-4.2.4.jar", b"")

    # App 3: vulnerable 4.1.9 exploded lib WITHOUT JMS transport
    app3_lib = tmp_path / "app3_rest" / "WEB-INF" / "lib"
    app3_lib.mkdir(parents=True)
    (app3_lib / "cxf-core-4.1.9.jar").write_text("", encoding="utf-8")

    # Unrelated non-CXF JAR
    with zipfile.ZipFile(tmp_path / "other.jar", "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")

    # Recursive scan must NOT stop at app1_patched; finds both vulnerable apps
    res_all = ApacheCXFAuditPlugin(str(tmp_path), {"recursive": True}).run_audit()
    assert res_all["status"] == "Vulnerable"
    assert res_all["vulnerable_artifacts_count"] == 2
    assert len(res_all["findings"]) == 3
    assert res_all["scanned_archives_count"] == 3
    assert res_all["jms_transport_detected"] is True
    assert res_all["detected_version"] == "4.2.4"

    # Recursive scan with require_jms=True flags only legacy-soap.war (app2)
    res_jms = ApacheCXFAuditPlugin(
        str(tmp_path), {"recursive": True, "require_jms": True}
    ).run_audit()
    assert res_jms["status"] == "Vulnerable"
    assert res_jms["vulnerable_artifacts_count"] == 1
    assert res_jms["detected_version"] == "4.2.4"

    # Recursive scan with max_depth=1 misses deeper apps -> Inconclusive (only other.jar scanned)
    res_shallow = ApacheCXFAuditPlugin(
        str(tmp_path), {"recursive": True, "max_depth": 0}
    ).run_audit()
    assert res_shallow["status"] == "Inconclusive"
    assert res_shallow["scanned_archives_count"] == 1
    assert res_shallow["findings"] == []


def test_apache_cxf_recursive_all_compliant_with_require_jms(tmp_path):
    war_dir = tmp_path / "srv" / "rest"
    war_dir.mkdir(parents=True)
    with zipfile.ZipFile(war_dir / "api.war", "w") as zf:
        zf.writestr("WEB-INF/lib/cxf-core-4.2.4.jar", b"")

    res_ok = ApacheCXFAuditPlugin(
        str(tmp_path), {"recursive": True, "require_jms": True}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["vulnerable_artifacts_count"] == 0
    assert res_ok["jms_transport_detected"] is False


def test_apache_cxf_maven_property_variant_and_jms_usage_indicators(tmp_path):
    proj = tmp_path / "legacy_service"
    res_dir = proj / "src" / "main" / "resources"
    res_dir.mkdir(parents=True)
    (proj / "pom.xml").write_text(
        "<project><properties><version-org.apache.cxf>3.3.5</version-org.apache.cxf></properties>"
        "<dependencies><dependency><groupId>org.apache.cxf</groupId>"
        "<artifactId>cxf-rt-transports-jms</artifactId></dependency></dependencies></project>",
        encoding="utf-8",
    )
    (res_dir / "cxf-servlet.xml").write_text(
        '<jaxws:endpoint address="jms:queue:orders" transportId="http://www.w3.org/2010/soapjms/"/>',
        encoding="utf-8",
    )
    res = ApacheCXFAuditPlugin(str(proj)).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.3.5"
    assert res["fixed_version"] == "3.6.14"
    assert res["jms_transport_detected"] is True
    assert any("cxf-servlet.xml" in ind and "soapjms" in ind for ind in res["jms_usage_indicators"])


def test_apache_cxf_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = json.dumps({"cxf": {"version": "4.1.8"}}).encode("utf-8")

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ApacheCXFAuditPlugin("https://cxf.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.1.8"
    assert res["fixed_version"] == "4.1.10"
