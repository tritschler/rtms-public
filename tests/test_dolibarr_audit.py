from plugins.dolibarr.dolibarr_cve_2026_142691_audit import (
    DolibarrAuditPlugin,
    is_dolibarr_version_vulnerable,
    parse_dolibarr_version,
)


def test_parse_dolibarr_version():
    assert parse_dolibarr_version('<meta name="generator" content="Dolibarr 24.0.4 (https://www.dolibarr.org)">') == (24, 0, 4)
    assert parse_dolibarr_version("style.css.php?version=20.0.2") == (20, 0, 2)
    assert parse_dolibarr_version("Dolibarr 24.0.5") == (24, 0, 5)
    assert parse_dolibarr_version("8.0.0") == (8, 0, 0)
    assert parse_dolibarr_version("") is None


def test_is_dolibarr_version_vulnerable():
    assert is_dolibarr_version_vulnerable((7, 0, 4))[0] is False
    assert is_dolibarr_version_vulnerable((8, 0, 0)) == (True, "24.0.5")
    assert is_dolibarr_version_vulnerable((20, 0, 2)) == (True, "24.0.5")
    assert is_dolibarr_version_vulnerable((24, 0, 4)) == (True, "24.0.5")
    assert is_dolibarr_version_vulnerable((24, 0, 5))[0] is False


def test_dolibarr_run_audit():
    res_v = DolibarrAuditPlugin("https://erp.example.com", {"dolibarr_version": "24.0.4"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-142691" in res_v["cve"]
    assert res_v["cvss"] == 9.2
    assert res_v["fixed_version"] == "24.0.5"

    res_ok = DolibarrAuditPlugin("https://erp.example.com", {"dolibarr_version": "24.0.5"}).run_audit()
    assert res_ok["status"] == "OK"
