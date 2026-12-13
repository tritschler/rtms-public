from plugins.incus.incus_cve_2026_150314_audit import (
    INCUS_ALL_CVES,
    IncusAuditPlugin,
    evaluate_incus_version,
    parse_incus_version,
)


def test_parse_incus_version():
    assert parse_incus_version("7.6.0") == (7, 6, 0)
    assert parse_incus_version("7.6") == (7, 6, 0)
    assert parse_incus_version("Incus 6.0.7") == (6, 0, 7)
    assert parse_incus_version('{"metadata":{"environment":{"server":"incus","server_version":"7.7.0"}}}') == (7, 7, 0)
    assert parse_incus_version("not-a-version") is None
    assert parse_incus_version("") is None


def test_evaluate_incus_version():
    vuln_lts, cves_lts, fixed_lts, _ = evaluate_incus_version((6, 0, 7))
    assert vuln_lts is True
    assert len(cves_lts) == 19
    assert "CVE-2026-150315" in cves_lts
    assert "CVE-2026-150314" in cves_lts
    assert "CVE-2026-150681" in cves_lts
    assert "CVE-2026-150682" not in cves_lts
    assert "CVE-2026-150683" in cves_lts
    assert "CVE-2026-150684" in cves_lts
    assert "6.0.8" in fixed_lts

    vuln_72, cves_72, fixed_72, _ = evaluate_incus_version((7, 2, 0))
    assert vuln_72 is True
    assert len(cves_72) == 18
    assert "CVE-2026-150315" not in cves_72
    assert "CVE-2026-150682" not in cves_72
    assert fixed_72 == "7.7.0"

    vuln_76, cves_76, fixed_76, _ = evaluate_incus_version((7, 6, 0))
    assert vuln_76 is True
    assert len(cves_76) == 19
    assert "CVE-2026-150315" not in cves_76
    assert "CVE-2026-150682" in cves_76
    assert "CVE-2026-150683" in cves_76
    assert "CVE-2026-150684" in cves_76
    assert fixed_76 == "7.7.0"

    vuln_77, cves_77, _, _ = evaluate_incus_version((7, 7, 0))
    assert vuln_77 is False
    assert cves_77 == []

    vuln_lts_patched, cves_lts_patched, _, _ = evaluate_incus_version((6, 0, 8), fixed_override=(6, 0, 8))
    assert vuln_lts_patched is False
    assert cves_lts_patched == []


def test_incus_run_audit():
    assert len(INCUS_ALL_CVES) == 20

    res_vuln = IncusAuditPlugin("https://incus.example.local:8443", {"incus_version": "6.0.7"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert len(res_vuln["cve"]) == 19
    assert res_vuln["cvss"] == 9.4
    assert res_vuln["detected_version"] == "6.0.7"

    res_76 = IncusAuditPlugin("https://incus.example.local:8443", {"incus_version": "7.6.0"}).run_audit()
    assert res_76["status"] == "Vulnerable"
    assert len(res_76["cve"]) == 19
    assert "CVE-2026-150682" in res_76["cve"]

    res_ok = IncusAuditPlugin("https://incus.example.local:8443", {"incus_version": "7.7.0"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = IncusAuditPlugin("https://incus.example.local:8443", {"incus_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
