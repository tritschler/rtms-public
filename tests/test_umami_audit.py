from plugins.umami.umami_cve_2026_138445_audit import (
    UmamiAuditPlugin,
    is_umami_version_vulnerable,
    parse_umami_version,
)


def test_parse_umami_version():
    assert parse_umami_version("3.5.0") == (3, 5, 0)
    assert parse_umami_version("v3.5.1") == (3, 5, 1)
    assert parse_umami_version("") is None


def test_is_umami_version_vulnerable():
    assert is_umami_version_vulnerable((3, 5, 0))[0] is True
    assert is_umami_version_vulnerable((3, 5, 1))[0] is False


def test_umami_run_audit():
    res_v = UmamiAuditPlugin("https://analytics.example.local", {"umami_version": "3.5.0"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138445" in res_v["cve"]

    res_ok = UmamiAuditPlugin("https://analytics.example.local", {"umami_version": "3.5.1"}).run_audit()
    assert res_ok["status"] == "OK"
