from plugins.artex.artex_cve_2026_140365_audit import (
    ArtexAuditPlugin,
    is_artex_version_vulnerable,
    parse_artex_version,
)


def test_parse_artex_version():
    assert parse_artex_version("0.4.0") == (0, 4, 0)
    assert parse_artex_version("ARTEX v0.5.0") == (0, 5, 0)
    assert parse_artex_version('{"version": "0.5.1"}') == (0, 5, 1)
    assert parse_artex_version("") is None


def test_is_artex_version_vulnerable():
    assert is_artex_version_vulnerable((0, 3, 9))[0] is False

    vuln_040, fixed_040, cves_040 = is_artex_version_vulnerable((0, 4, 0))
    assert vuln_040 is True
    assert fixed_040 == "0.5.1"
    assert set(cves_040) == {"CVE-2026-140365", "CVE-2026-140422"}

    vuln_050, fixed_050, cves_050 = is_artex_version_vulnerable((0, 5, 0))
    assert vuln_050 is True
    assert fixed_050 == "0.5.1"
    assert cves_050 == ["CVE-2026-140365"]

    assert is_artex_version_vulnerable((0, 5, 1))[0] is False


def test_artex_run_audit():
    res_v = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.4.2"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert set(res_v["cve"]) == {"CVE-2026-140365", "CVE-2026-140422"}
    assert res_v["fixed_version"] == "0.5.1"

    res_050 = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.5.0"}).run_audit()
    assert res_050["status"] == "Vulnerable"
    assert res_050["cve"] == ["CVE-2026-140365"]

    res_ok = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.5.1"}).run_audit()
    assert res_ok["status"] == "OK"
