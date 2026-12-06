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

    vuln_060, fixed_060, cves_060 = is_artex_version_vulnerable((0, 6, 0))
    assert vuln_060 is True
    assert fixed_060 == "0.7.0"
    assert cves_060 == ["CVE-2026-145659"]

    vuln_065, fixed_065, cves_065 = is_artex_version_vulnerable((0, 6, 5))
    assert vuln_065 is True
    assert fixed_065 == "0.7.0"
    assert cves_065 == ["CVE-2026-145659"]

    assert is_artex_version_vulnerable((0, 7, 0))[0] is False


def test_artex_run_audit():
    res_v = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.4.2"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert set(res_v["cve"]) == {"CVE-2026-140365", "CVE-2026-140422"}
    assert res_v["fixed_version"] == "0.5.1"
    assert res_v["cvss"] == 9.2

    res_050 = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.5.0"}).run_audit()
    assert res_050["status"] == "Vulnerable"
    assert res_050["cve"] == ["CVE-2026-140365"]

    res_ok_051 = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.5.1"}).run_audit()
    assert res_ok_051["status"] == "OK"

    res_062 = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.6.2"}).run_audit()
    assert res_062["status"] == "Vulnerable"
    assert res_062["cve"] == ["CVE-2026-145659"]
    assert res_062["fixed_version"] == "0.7.0"
    assert res_062["cvss"] == 9.3

    res_ok_070 = ArtexAuditPlugin("http://artex.example.local:8787", {"artex_version": "0.7.0"}).run_audit()
    assert res_ok_070["status"] == "OK"
