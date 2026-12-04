from pathlib import Path

from plugins.apache_camel.apache_camel_cve_2026_115689_audit import (
    ApacheCamelAuditPlugin,
    is_apache_camel_version_vulnerable,
    parse_apache_camel_version,
)


def test_parse_apache_camel_version():
    assert parse_apache_camel_version("4.18.5") == (4, 18, 5)
    assert parse_apache_camel_version("Apache Camel 4.22.2") == (4, 22, 2)
    assert parse_apache_camel_version("<camel.version>4.23.1</camel.version>") == (4, 23, 1)
    assert parse_apache_camel_version('{"camelVersion": "4.24.0"}') == (4, 24, 0)
    assert parse_apache_camel_version("") is None


def test_is_apache_camel_version_vulnerable():
    assert is_apache_camel_version_vulnerable((3, 22, 4))[0] is False
    assert is_apache_camel_version_vulnerable((4, 0, 0))[0] is True
    assert is_apache_camel_version_vulnerable((4, 18, 5))[:2] == (True, "4.18.6")
    assert is_apache_camel_version_vulnerable((4, 18, 6))[0] is False
    assert is_apache_camel_version_vulnerable((4, 19, 0))[:2] == (True, "4.22.3")
    assert is_apache_camel_version_vulnerable((4, 22, 2))[:2] == (True, "4.22.3")
    assert is_apache_camel_version_vulnerable((4, 22, 3))[0] is False
    assert is_apache_camel_version_vulnerable((4, 23, 0))[:2] == (True, "4.24.0")
    assert is_apache_camel_version_vulnerable((4, 24, 0))[0] is False


def test_apache_camel_run_audit(tmp_path: Path):
    res_v = ApacheCamelAuditPlugin("http://camel.example.local:8080", {"camel_version": "4.22.2"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-115689" in res_v["cve"]
    assert res_v["cvss"] == 9.1
    assert res_v["fixed_version"] == "4.22.3"

    res_ok = ApacheCamelAuditPlugin("http://camel.example.local:8080", {"camel_version": "4.24.0"}).run_audit()
    assert res_ok["status"] == "OK"

    pom = tmp_path / "pom.xml"
    pom.write_text("<properties><camel.version>4.18.5</camel.version></properties>", encoding="utf-8")
    res_dir = ApacheCamelAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["fixed_version"] == "4.18.6"
