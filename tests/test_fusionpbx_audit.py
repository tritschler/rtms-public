from plugins.fusionpbx.fusionpbx_cve_2026_151154_audit import (
    FusionPBXAuditPlugin,
    is_fusionpbx_version_vulnerable,
    parse_fusionpbx_version,
)


def test_parse_fusionpbx_version():
    assert parse_fusionpbx_version("5.6.5") == (5, 6, 5)
    assert parse_fusionpbx_version("v5.6.6") == (5, 6, 6)
    assert parse_fusionpbx_version("FusionPBX 5.4.2") == (5, 4, 2)
    php_snippet = """
    class software {
        public static function version() {
            return '5.6.5';
        }
    }
    """
    assert parse_fusionpbx_version(php_snippet) == (5, 6, 5)
    assert parse_fusionpbx_version("not-a-version") is None


def test_is_fusionpbx_version_vulnerable():
    assert is_fusionpbx_version_vulnerable((5, 6, 5))[:2] == (True, "5.6.6")
    assert is_fusionpbx_version_vulnerable((5, 0, 1))[:2] == (True, "5.6.6")
    assert is_fusionpbx_version_vulnerable((5, 6, 6))[0] is False
    assert is_fusionpbx_version_vulnerable((6, 0, 0))[0] is False


def test_fusionpbx_run_audit_and_local_scan(tmp_path):
    res_vuln = FusionPBXAuditPlugin("https://pbx.example.local", {"fusionpbx_version": "5.6.5"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-151154"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["detected_version"] == "5.6.5"
    assert res_vuln["fixed_version"] == "5.6.6"

    res_ok = FusionPBXAuditPlugin("https://pbx.example.local", {"fusionpbx_version": "5.6.6"}).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["severity"] == "NONE"

    res_bad = FusionPBXAuditPlugin("https://pbx.example.local", {"fusionpbx_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    sw_dir = tmp_path / "resources" / "classes"
    sw_dir.mkdir(parents=True)
    (sw_dir / "software.php").write_text(
        "<?php class software { public static function version() { return '5.6.4'; } }\n",
        encoding="utf-8",
    )
    res_local = FusionPBXAuditPlugin(str(tmp_path)).run_audit()
    assert res_local["status"] == "Vulnerable"
    assert res_local["detected_version"] == "5.6.4"
    assert res_local["cve"] == ["CVE-2026-151154"]
