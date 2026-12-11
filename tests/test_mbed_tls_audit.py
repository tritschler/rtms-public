from pathlib import Path

from plugins.mbed_tls.mbed_tls_cve_2026_10728_audit import (
    MbedTLSAuditPlugin,
    is_mbed_tls_version_vulnerable,
    parse_mbed_tls_version,
)


def test_parse_mbed_tls_version():
    assert parse_mbed_tls_version("3.6.6") == (3, 6, 6)
    assert parse_mbed_tls_version("Mbed TLS 4.1.0") == (4, 1, 0)
    assert parse_mbed_tls_version('#define MBEDTLS_VERSION_STRING "3.6.5"') == (3, 6, 5)
    assert parse_mbed_tls_version("Server: mbedtls/4.0.0") == (4, 0, 0)
    assert parse_mbed_tls_version("") is None


def test_is_mbed_tls_version_vulnerable():
    assert is_mbed_tls_version_vulnerable((2, 28, 9))[0] is True
    assert is_mbed_tls_version_vulnerable((3, 6, 6))[:2] == (True, "3.6.7")
    assert is_mbed_tls_version_vulnerable((3, 6, 7))[0] is False
    assert is_mbed_tls_version_vulnerable((4, 0, 0))[:2] == (True, "4.1.1")
    assert is_mbed_tls_version_vulnerable((4, 1, 0))[:2] == (True, "4.1.1")
    assert is_mbed_tls_version_vulnerable((4, 1, 1))[0] is False


def test_mbed_tls_run_audit(tmp_path: Path):
    res_v3 = MbedTLSAuditPlugin("gw.example.local", {"mbed_tls_version": "3.6.6"}).run_audit()
    assert res_v3["status"] == "Vulnerable"
    assert res_v3["cve"] == ["CVE-2026-10728"]
    assert res_v3["cvss"] == 9.1
    assert res_v3["fixed_version"] == "3.6.7"

    res_v4 = MbedTLSAuditPlugin("gw.example.local", {"mbed_tls_version": "4.1.0"}).run_audit()
    assert res_v4["status"] == "Vulnerable"
    assert res_v4["fixed_version"] == "4.1.1"

    res_ok = MbedTLSAuditPlugin("gw.example.local", {"mbed_tls_version": "3.6.7"}).run_audit()
    assert res_ok["status"] == "OK"

    res_ok4 = MbedTLSAuditPlugin("gw.example.local", {"mbed_tls_version": "4.1.1"}).run_audit()
    assert res_ok4["status"] == "OK"

    hdr_dir = tmp_path / "include" / "mbedtls"
    hdr_dir.mkdir(parents=True)
    (hdr_dir / "build_info.h").write_text('#define MBEDTLS_VERSION_STRING "3.6.5"\n', encoding="utf-8")
    res_dir = MbedTLSAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.6.5"
