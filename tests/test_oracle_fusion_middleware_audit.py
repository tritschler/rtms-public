from plugins.oracle_fusion_middleware.oracle_fusion_middleware_cve_2026_127468_audit import (
    ORACLE_FMW_CVES,
    OracleFusionMiddlewareAuditPlugin,
    evaluate_fmw_version,
    parse_fmw_version,
)


def test_parse_fmw_version():
    assert parse_fmw_version("12.2.1.4.0") == "12.2.1.4.0"
    assert parse_fmw_version("12.2.1.19") == "12.2.1.19.0"
    assert parse_fmw_version("14.1.2.0.0") == "14.1.2.0.0"
    assert parse_fmw_version("Oracle OID 14.1.2.1.0") == "14.1.2.1.0"
    assert parse_fmw_version("") is None


def test_evaluate_fmw_version():
    assert len(ORACLE_FMW_CVES) == 11

    # Oracle Forms 12.2.1.19.0 -> 2 CVEs (9.9 max)
    vuln, cves, cvss, _, _ = evaluate_fmw_version("12.2.1.19.0", product="forms")
    assert vuln is True
    assert set(cves) == {"CVE-2026-127470", "CVE-2026-127468"}
    assert cvss == 9.9

    # Oracle OID 14.1.2.1.0 -> 5 CVEs (9.8 max)
    vuln, cves, cvss, _, _ = evaluate_fmw_version("14.1.2.1.0", product="oid")
    assert vuln is True
    assert set(cves) == {
        "CVE-2026-127463",
        "CVE-2026-127454",
        "CVE-2026-127451",
        "CVE-2026-127448",
        "CVE-2026-127457",
    }
    assert cvss == 9.8

    # Oracle MFT 12.2.1.4.0 -> CVE-2026-127438
    vuln, cves, cvss, _, _ = evaluate_fmw_version("12.2.1.4.0", product="mft")
    assert vuln is True
    assert cves == ["CVE-2026-127438"]
    assert cvss == 9.8

    # Oracle BPM 14.1.2.0.0 -> 2 CVEs
    vuln, cves, cvss, _, _ = evaluate_fmw_version("14.1.2.0.0", product="bpm")
    assert vuln is True
    assert set(cves) == {"CVE-2026-127434", "CVE-2026-127436"}
    assert cvss == 9.6

    # Oracle SDP 14.1.2.0.0 -> CVE-2026-127430 (9.9)
    vuln, cves, cvss, _, _ = evaluate_fmw_version("14.1.2.0.0", product="sdp")
    assert vuln is True
    assert cves == ["CVE-2026-127430"]
    assert cvss == 9.9

    # Patched via CPU flag
    assert evaluate_fmw_version("12.2.1.4.0", product="oid", cpu_patched=True)[0] is False
    # Outside affected versions
    assert evaluate_fmw_version("14.2.0.0.0")[0] is False


def test_oracle_fmw_run_audit():
    res_oid = OracleFusionMiddlewareAuditPlugin(
        "oid.example.local", {"fmw_version": "12.2.1.4.0", "product": "oid"}
    ).run_audit()
    assert res_oid["status"] == "Vulnerable"
    assert len(res_oid["cve"]) == 5
    assert res_oid["cvss"] == 9.8

    res_ok = OracleFusionMiddlewareAuditPlugin(
        "oid.example.local", {"fmw_version": "12.2.1.4.0", "product": "oid", "cpu_patched": True}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = OracleFusionMiddlewareAuditPlugin("oid.example.local", {"fmw_version": "bad"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
