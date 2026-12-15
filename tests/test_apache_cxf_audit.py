import json
from unittest.mock import MagicMock, patch

from plugins.apache_cxf.apache_cxf_cve_2026_135912_audit import (
    APACHE_CXF_CVES,
    ApacheCXFAuditPlugin,
    is_apache_cxf_version_vulnerable,
    parse_apache_cxf_version,
)


def test_parse_apache_cxf_version():
    assert parse_apache_cxf_version("4.2.4") == (4, 2, 4, ())
    assert parse_apache_cxf_version("Apache CXF 4.1.9") == (4, 1, 9, ())
    assert parse_apache_cxf_version("<cxf.version>3.6.13</cxf.version>") == (3, 6, 13, ())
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

    res_ok = ApacheCXFAuditPlugin("cxf.example.local", {"cxf_version": "4.1.10"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = ApacheCXFAuditPlugin("cxf.example.local", {"cxf_version": "unknown"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    # Local Maven pom.xml scan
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

    # Local JAR filename scan in WEB-INF/lib
    war_dir = tmp_path / "war_app"
    lib_dir = war_dir / "WEB-INF" / "lib"
    lib_dir.mkdir(parents=True)
    (lib_dir / "cxf-rt-transports-jms-4.2.5.jar").write_text("", encoding="utf-8")
    res_jar = ApacheCXFAuditPlugin(str(war_dir)).run_audit()
    assert res_jar["status"] == "OK"
    assert res_jar["detected_version"] == "4.2.5"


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
