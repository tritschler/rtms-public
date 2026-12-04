from pathlib import Path

from plugins.python_certifi.python_certifi_cve_2026_144304_audit import (
    PythonCertifiAuditPlugin,
    is_certifi_version_vulnerable,
    parse_certifi_version,
)


def test_parse_certifi_version():
    assert parse_certifi_version("2026.10.18") == (2026, 10, 18)
    assert parse_certifi_version("2025.8.3") == (2025, 8, 3)
    assert parse_certifi_version("certifi==2019.03.09") == (2019, 3, 9)
    assert parse_certifi_version('name = "certifi"\nversion = "2026.02.25"') == (2026, 2, 25)
    assert parse_certifi_version("") is None


def test_is_certifi_version_vulnerable():
    assert is_certifi_version_vulnerable((2019, 3, 8))[0] is False
    assert is_certifi_version_vulnerable((2019, 3, 9))[0] is True
    assert is_certifi_version_vulnerable((2025, 8, 3))[0] is True
    assert is_certifi_version_vulnerable((2026, 10, 17))[0] is True
    assert is_certifi_version_vulnerable((2026, 10, 18))[0] is False


def test_python_certifi_run_audit(tmp_path: Path):
    res_v = PythonCertifiAuditPlugin("app.example.local", {"certifi_version": "2025.8.3"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-144304" in res_v["cve"]
    assert res_v["cvss"] == 9.1
    assert res_v["fixed_version"] == "2026.10.18"

    res_ok = PythonCertifiAuditPlugin("app.example.local", {"certifi_version": "2026.10.18"}).run_audit()
    assert res_ok["status"] == "OK"

    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.3\ncertifi==2026.02.25\n", encoding="utf-8")
    res_dir = PythonCertifiAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2026.02.25"
