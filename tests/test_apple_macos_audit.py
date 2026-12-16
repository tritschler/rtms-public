import plistlib
from pathlib import Path

from plugins.apple_macos.apple_macos_cve_2026_145393_audit import (
    AppleMacOSAuditPlugin,
    evaluate_macos_version,
    parse_macos_version,
)


def test_parse_macos_version():
    assert parse_macos_version("15.8.3") == (15, 8, 3)
    assert parse_macos_version("26.7.4") == (26, 7, 4)
    assert parse_macos_version("27.3") == (27, 3, 0)
    assert parse_macos_version("macOS Sequoia 15.8.4") == (15, 8, 4)
    assert parse_macos_version("macOS Golden Gate 27.2") == (27, 2, 0)
    assert parse_macos_version("") is None


def test_evaluate_macos_version():
    # Sequoia 15.x
    assert evaluate_macos_version((15, 8, 3))[:3] == (True, ["CVE-2026-145393"], "15.8.4")
    assert evaluate_macos_version((15, 8, 4))[0] is False

    # Tahoe 26.x
    assert evaluate_macos_version((26, 7, 3))[:3] == (True, ["CVE-2026-145393"], "26.7.4")
    assert evaluate_macos_version((26, 7, 4))[0] is False

    # Golden Gate 27.x (affected by both CVE-2026-145393 and CVE-2026-132473)
    assert evaluate_macos_version((27, 2, 0))[:3] == (True, ["CVE-2026-145393", "CVE-2026-132473"], "27.3")
    assert evaluate_macos_version((27, 3, 0))[0] is False


def test_apple_macos_run_audit_and_plist(tmp_path: Path):
    res_vuln = AppleMacOSAuditPlugin("macbook-01", {"macos_version": "27.2"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-145393", "CVE-2026-132473"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "27.3"

    res_ok = AppleMacOSAuditPlugin("macbook-02", {"macos_version": "26.7.4"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    # Mock SystemVersion.plist read-only inspection
    mock_plist = tmp_path / "SystemVersion.plist"
    with open(mock_plist, "wb") as f:
        plistlib.dump(
            {
                "ProductName": "macOS",
                "ProductVersion": "15.8.3",
                "ProductBuildVersion": "24G100",
            },
            f,
        )

    res_plist = AppleMacOSAuditPlugin("localhost", {"plist_path": str(mock_plist)}).run_audit()
    assert res_plist["status"] == "Vulnerable"
    assert res_plist["cve"] == ["CVE-2026-145393"]
    assert res_plist["detected_version"] == "15.8.3"

    res_bad = AppleMacOSAuditPlugin("macbook-03", {"macos_version": "not-a-version"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
