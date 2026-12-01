from plugins.vite.vite_cve_2026_140097_audit import (
    ViteAuditPlugin,
    is_vite_version_vulnerable,
    parse_vite_version,
)


def test_parse_vite_version():
    assert parse_vite_version("6.4.5") == ("vite", (6, 4, 5))
    assert parse_vite_version("vite-plus 1.5.0") == ("vite-plus", (1, 5, 0))
    assert parse_vite_version("1.5.1", explicit_package="vite-plus") == ("vite-plus", (1, 5, 1))
    assert parse_vite_version("") is None


def test_is_vite_version_vulnerable():
    assert is_vite_version_vulnerable("vite", (4, 0, 0)) == (True, "6.4.6")
    assert is_vite_version_vulnerable("vite", (6, 4, 5)) == (True, "6.4.6")
    assert is_vite_version_vulnerable("vite", (6, 4, 6))[0] is False
    assert is_vite_version_vulnerable("vite", (7, 3, 7)) == (True, "7.3.8")
    assert is_vite_version_vulnerable("vite", (7, 3, 8))[0] is False
    assert is_vite_version_vulnerable("vite", (8, 1, 6)) == (True, "8.1.7")
    assert is_vite_version_vulnerable("vite", (8, 1, 7))[0] is False
    assert is_vite_version_vulnerable("vite", (8, 2, 4)) == (True, "8.2.5")
    assert is_vite_version_vulnerable("vite", (8, 2, 5))[0] is False
    assert is_vite_version_vulnerable("vite", (8, 3, 6)) == (True, "8.3.7")
    assert is_vite_version_vulnerable("vite", (8, 3, 7))[0] is False
    assert is_vite_version_vulnerable("vite-plus", (1, 5, 0)) == (True, "1.5.1")
    assert is_vite_version_vulnerable("vite-plus", (1, 5, 1))[0] is False


def test_vite_run_audit():
    res_v = ViteAuditPlugin(
        "http://dev.example.local:5173", {"vite_version": "8.3.6"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-140097" in res_v["cve"]
    assert res_v["fixed_version"] == "8.3.7"

    res_vp = ViteAuditPlugin(
        "http://dev.example.local:5173", {"vite_version": "1.5.0", "package": "vite-plus"}
    ).run_audit()
    assert res_vp["status"] == "Vulnerable"
    assert res_vp["fixed_version"] == "1.5.1"

    res_ok = ViteAuditPlugin(
        "http://dev.example.local:5173", {"vite_version": "8.3.7"}
    ).run_audit()
    assert res_ok["status"] == "OK"
