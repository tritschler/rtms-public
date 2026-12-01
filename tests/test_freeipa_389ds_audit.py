from plugins.freeipa_389ds.freeipa_389ds_cve_2026_108122_audit import (
    FreeIPA389DSAuditPlugin,
    is_freeipa_389ds_vulnerable,
    parse_freeipa_389ds_version,
)


def test_parse_freeipa_389ds_version():
    assert parse_freeipa_389ds_version("FreeIPA 4.12.2") == ("freeipa", (4, 12, 2))
    assert parse_freeipa_389ds_version("389-Directory/2.4.5 B2025.001") == ("389-ds", (2, 4, 5))
    assert parse_freeipa_389ds_version("Red Hat Directory Server 12.1.0") == ("rhds", (12, 1, 0))
    assert parse_freeipa_389ds_version("") is None


def test_is_freeipa_389ds_vulnerable():
    vuln_ipa, _, cves_ipa, _ = is_freeipa_389ds_vulnerable("freeipa", (4, 12, 2))
    assert vuln_ipa is True
    assert set(cves_ipa) == {
        "CVE-2026-108122",
        "CVE-2026-115422",
        "CVE-2026-90958",
        "CVE-2026-107934",
    }

    vuln_ipa_ok, _, _, _ = is_freeipa_389ds_vulnerable("freeipa", (4, 13, 0))
    assert vuln_ipa_ok is False

    vuln_ds, _, cves_ds, _ = is_freeipa_389ds_vulnerable("389-ds", (2, 4, 5))
    assert vuln_ds is True
    assert cves_ds == ["CVE-2026-115422"]

    vuln_rhds, _, cves_rhds, _ = is_freeipa_389ds_vulnerable("rhds", (12, 0, 0))
    assert vuln_rhds is True
    assert cves_rhds == ["CVE-2026-115422"]

    vuln_override, _, _, _ = is_freeipa_389ds_vulnerable(
        "389-ds", (2, 4, 6), fixed_override=(2, 4, 6)
    )
    assert vuln_override is False


def test_freeipa_389ds_run_audit():
    res_v = FreeIPA389DSAuditPlugin(
        "idm.example.local", {"version": "FreeIPA 4.12.2"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-108122" in res_v["cve"]
    assert "CVE-2026-115422" in res_v["cve"]

    res_ds = FreeIPA389DSAuditPlugin(
        "ldap.example.local", {"version": "389-Directory/2.4.5"}
    ).run_audit()
    assert res_ds["status"] == "Vulnerable"
    assert res_ds["cve"] == ["CVE-2026-115422"]

    res_ok = FreeIPA389DSAuditPlugin(
        "idm.example.local", {"version": "FreeIPA 4.13.0"}
    ).run_audit()
    assert res_ok["status"] == "OK"
