from unittest.mock import MagicMock, patch

from plugins.eclipse_mojarra.eclipse_mojarra_cve_2026_147453_audit import (
    MOJARRA_CVES,
    EclipseMojarraAuditPlugin,
    format_mojarra_version,
    is_eclipse_mojarra_version_vulnerable,
    parse_eclipse_mojarra_version,
)


def test_parse_eclipse_mojarra_version():
    assert parse_eclipse_mojarra_version("2.3.3.102") == (2, 3, 3, 102, ())
    assert parse_eclipse_mojarra_version("4.0.31") == (4, 0, 31, 0, ())
    assert parse_eclipse_mojarra_version("5.0.0-M14") == (5, 0, 0, 0, ("m", 14))
    assert parse_eclipse_mojarra_version("<mojarra.version>4.1.22</mojarra.version>") == (
        4,
        1,
        22,
        0,
        (),
    )
    assert parse_eclipse_mojarra_version("org.glassfish:jakarta.faces:4.0.32") == (
        4,
        0,
        32,
        0,
        (),
    )
    assert parse_eclipse_mojarra_version("X-Powered-By: JSF/2.3") is None
    assert parse_eclipse_mojarra_version("invalid") is None
    assert format_mojarra_version((5, 0, 0, 0, ("m", 14))) == "5.0.0-M14"
    assert format_mojarra_version((2, 3, 3, 102, ())) == "2.3.3.102"


def test_is_eclipse_mojarra_version_vulnerable():
    # Below 2.3.3.102 -> Not affected
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("2.3.3.101"))[0] is False
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("2.3.2"))[0] is False

    # 2.3.3.102 through 4.0.31 -> Vulnerable (fixed in 4.0.32)
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("2.3.3.102"))[:2] == (
        True,
        "4.0.32",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("2.3.21"))[:2] == (
        True,
        "4.0.32",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("3.0.5"))[:2] == (
        True,
        "4.0.32",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("4.0.31"))[:2] == (
        True,
        "4.0.32",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("4.0.32"))[0] is False

    # 4.1.0 through 4.1.22 -> Vulnerable (fixed in 4.1.23)
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("4.1.0"))[:2] == (
        True,
        "4.1.23",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("4.1.22"))[:2] == (
        True,
        "4.1.23",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("4.1.23"))[0] is False

    # 5.0.0-M1 through 5.0.0-M14 -> Vulnerable (fixed in 5.0.0-M15)
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("5.0.0-M1"))[:2] == (
        True,
        "5.0.0-M15",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("5.0.0-M2"))[:2] == (
        True,
        "5.0.0-M15",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("5.0.0-M14"))[:2] == (
        True,
        "5.0.0-M15",
    )
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("5.0.0-M15"))[0] is False
    assert is_eclipse_mojarra_version_vulnerable(parse_eclipse_mojarra_version("5.0.0"))[0] is False


def test_eclipse_mojarra_run_audit_and_local_scan(tmp_path):
    assert MOJARRA_CVES == ["CVE-2026-147453"]

    res_vuln = EclipseMojarraAuditPlugin(
        "https://app.example.local", {"mojarra_version": "4.0.31"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-147453"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["fixed_version"] == "4.0.32"

    res_m14 = EclipseMojarraAuditPlugin(
        "https://app.example.local", {"mojarra_version": "5.0.0-M14"}
    ).run_audit()
    assert res_m14["status"] == "Vulnerable"
    assert res_m14["detected_version"] == "5.0.0-M14"
    assert res_m14["fixed_version"] == "5.0.0-M15"

    res_ok = EclipseMojarraAuditPlugin(
        "https://app.example.local", {"mojarra_version": "4.1.23"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = EclipseMojarraAuditPlugin(
        "https://app.example.local", {"mojarra_version": "invalid"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"

    # Local Payara / GlassFish modules JAR scan
    server_dir = tmp_path / "payara"
    modules_dir = server_dir / "glassfish" / "modules"
    modules_dir.mkdir(parents=True)
    (modules_dir / "jakarta.faces-4.1.20.jar").write_text("", encoding="utf-8")
    res_jar = EclipseMojarraAuditPlugin(str(server_dir)).run_audit()
    assert res_jar["status"] == "Vulnerable"
    assert res_jar["detected_version"] == "4.1.20"
    assert res_jar["fixed_version"] == "4.1.23"

    # Local Maven pom.xml scan
    mvn_dir = tmp_path / "mvn_app"
    mvn_dir.mkdir()
    (mvn_dir / "pom.xml").write_text(
        "<dependency><groupId>org.glassfish</groupId><artifactId>jakarta.faces</artifactId><version>4.0.32</version></dependency>",
        encoding="utf-8",
    )
    res_mvn = EclipseMojarraAuditPlugin(str(mvn_dir)).run_audit()
    assert res_mvn["status"] == "OK"
    assert res_mvn["detected_version"] == "4.0.32"


def test_eclipse_mojarra_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.headers = {"X-Powered-By": "Mojarra 4.0.30"}
    mock_resp.read.return_value = b"<html><body>Faces App</body></html>"

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = EclipseMojarraAuditPlugin("https://app.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "4.0.30"
    assert res["fixed_version"] == "4.0.32"
