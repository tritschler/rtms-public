from plugins.android.android_cve_2026_58983_audit import (
    ANDROID_CVES,
    AndroidAuditPlugin,
    is_android_vulnerable,
    parse_android_release,
    parse_android_security_patch,
)


def test_parse_android_release_and_patch():
    assert parse_android_release("17-qpr2") == (17, 2)
    assert parse_android_release("Android 17 QPR3") == (17, 3)
    assert parse_android_release("Android 18") == (18, None)
    assert parse_android_release("") is None

    assert parse_android_security_patch("2026-11-05") == (2026, 11, 5)
    assert parse_android_security_patch("ro.build.version.security_patch=2026-12-05") == (2026, 12, 5)
    assert parse_android_security_patch("invalid") is None


def test_is_android_vulnerable():
    assert is_android_vulnerable(release=(17, 2))[0] is True
    assert is_android_vulnerable(release=(17, 3))[0] is False
    assert is_android_vulnerable(release=(18, None))[0] is False
    assert is_android_vulnerable(patch_level=(2026, 11, 5))[0] is True
    assert is_android_vulnerable(patch_level=(2026, 12, 1))[0] is True
    assert is_android_vulnerable(patch_level=(2026, 12, 5))[0] is False


def test_android_run_audit():
    res_qpr2 = AndroidAuditPlugin("mdm-device-01", {"android_version": "17-qpr2"}).run_audit()
    assert res_qpr2["status"] == "Vulnerable"
    assert len(res_qpr2["cve"]) == 8
    assert set(res_qpr2["cve"]) == set(ANDROID_CVES)
    assert res_qpr2["cvss"] == 9.8

    res_patched = AndroidAuditPlugin("mdm-device-01", {"android_version": "17-qpr2 / 2026-12-05"}).run_audit()
    assert res_patched["status"] == "OK"

    res_inc = AndroidAuditPlugin("mdm-device-01", {}).run_audit()
    assert res_inc["status"] == "Inconclusive"
