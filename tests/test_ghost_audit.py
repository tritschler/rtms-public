from plugins.ghost.ghost_cve_2026_140406_audit import (
    GhostAuditPlugin,
    is_ghost_version_vulnerable,
    parse_ghost_version,
)


def test_parse_ghost_version():
    assert parse_ghost_version('<meta name="generator" content="Ghost 5.109">') == (5, 109, 0, "")
    assert parse_ghost_version('{"site": {"version": "6.75.4"}}') == (6, 75, 4, "")
    assert parse_ghost_version("1.0.0-alpha.8") == (1, 0, 0, "alpha.8")
    assert parse_ghost_version("Ghost 6.76.0") == (6, 76, 0, "")
    assert parse_ghost_version("") is None


def test_is_ghost_version_vulnerable():
    assert is_ghost_version_vulnerable((1, 0, 0, "alpha.7"))[0] is False
    assert is_ghost_version_vulnerable((1, 0, 0, "alpha.8")) == (True, "6.76.0")
    assert is_ghost_version_vulnerable((5, 109, 0, "")) == (True, "6.76.0")
    assert is_ghost_version_vulnerable((6, 75, 9, "")) == (True, "6.76.0")
    assert is_ghost_version_vulnerable((6, 76, 0, "rc.1")) == (True, "6.76.0")
    assert is_ghost_version_vulnerable((6, 76, 0, ""))[0] is False
    assert is_ghost_version_vulnerable((6, 77, 1, ""))[0] is False


def test_ghost_run_audit():
    res_v = GhostAuditPlugin("https://blog.example.com", {"ghost_version": "6.75.0"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-140406" in res_v["cve"]
    assert res_v["fixed_version"] == "6.76.0"

    res_ok = GhostAuditPlugin("https://blog.example.com", {"ghost_version": "6.76.0"}).run_audit()
    assert res_ok["status"] == "OK"
