from pathlib import Path

from plugins.apache_httpd.apache_httpd_cve_2026_137827_audit import (
    ApacheHttpdAuditPlugin,
    is_apache_httpd_version_vulnerable,
    parse_apache_httpd_version,
)


def test_parse_apache_httpd_version():
    assert parse_apache_httpd_version("2.4.71") == (2, 4, 71)
    assert parse_apache_httpd_version("Apache/2.4.62 (Red Hat Enterprise Linux)") == (2, 4, 62)
    assert parse_apache_httpd_version("httpd-2.4.72-1.el10") == (2, 4, 72)
    assert parse_apache_httpd_version("nginx/1.28.0") is None
    assert parse_apache_httpd_version("") is None


def test_is_apache_httpd_version_vulnerable():
    assert is_apache_httpd_version_vulnerable((2, 4, 16))[0] is False
    assert is_apache_httpd_version_vulnerable((2, 4, 17))[:2] == (True, "2.4.72")
    assert is_apache_httpd_version_vulnerable((2, 4, 71))[:2] == (True, "2.4.72")
    assert is_apache_httpd_version_vulnerable((2, 4, 72))[0] is False
    assert is_apache_httpd_version_vulnerable((2, 4, 62), fixed_override=(2, 4, 62))[0] is False
    assert is_apache_httpd_version_vulnerable((2, 4, 61), fixed_override=(2, 4, 62))[0] is True


def test_apache_httpd_run_audit(tmp_path: Path):
    res_v = ApacheHttpdAuditPlugin(
        "https://web.example.local", {"apache_version": "2.4.71", "http2_enabled": True}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == ["CVE-2026-137827"]
    assert res_v["cvss"] == 9.8
    assert res_v["fixed_version"] == "2.4.72"
    assert res_v["http2_active"] is True
    assert "ALPN h2" in res_v["finding"]

    res_ok = ApacheHttpdAuditPlugin(
        "https://web.example.local", {"apache_version": "2.4.72"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    conf = tmp_path / "httpd.conf"
    conf.write_text("Protocols h2 http/1.1\nHostnameLookups On\nRequire host example.com\n", encoding="utf-8")
    res_cfg = ApacheHttpdAuditPlugin(
        "https://web.example.local", {"apache_version": "2.4.65", "config_dir": str(tmp_path)}
    ).run_audit()
    assert res_cfg["status"] == "Vulnerable"
    assert any("HostnameLookups" in e for e in res_cfg["evidence"])
    assert any("Require host" in e for e in res_cfg["evidence"])
