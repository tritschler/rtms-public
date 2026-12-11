from plugins.redhat_openshift.redhat_openshift_cve_2026_140094_audit import (
    RedHatOpenShiftAuditPlugin,
    is_openshift_version_vulnerable,
    parse_openshift_version,
)


def test_parse_openshift_version():
    assert parse_openshift_version("4.16.12") == (4, 16, 12)
    assert parse_openshift_version("openshiftVersion: v5.0.0") == (5, 0, 0)
    assert parse_openshift_version("") is None


def test_is_openshift_version_vulnerable():
    assert is_openshift_version_vulnerable((4, 16, 12))[0] is True
    assert is_openshift_version_vulnerable((5, 0, 0))[0] is True
    assert is_openshift_version_vulnerable((4, 21, 0))[0] is False
    assert is_openshift_version_vulnerable((5, 0, 1))[0] is False
    assert is_openshift_version_vulnerable((4, 16, 20), fixed_override=(4, 16, 20))[0] is False
    assert is_openshift_version_vulnerable((4, 16, 19), fixed_override=(4, 16, 20))[0] is True


def test_redhat_openshift_run_audit():
    res_v = RedHatOpenShiftAuditPlugin(
        "https://api.ocp.example.local:6443", {"openshift_version": "4.18.2"}
    ).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-140094" in res_v["cve"]
    assert "CVE-2026-141373" in res_v["cve"]
    assert res_v["cvss"] == 9.9

    res_v5 = RedHatOpenShiftAuditPlugin(
        "https://api.ocp.example.local:6443", {"openshift_version": "5.0.0"}
    ).run_audit()
    assert res_v5["status"] == "Vulnerable"
    assert res_v5["cve"] == ["CVE-2026-140094"]

    res_ok = RedHatOpenShiftAuditPlugin(
        "https://api.ocp.example.local:6443",
        {"openshift_version": "4.18.10", "fixed_version": "4.18.10"},
    ).run_audit()
    assert res_ok["status"] == "OK"
