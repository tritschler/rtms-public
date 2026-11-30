from plugins.databasement.databasement_cve_2026_138223_audit import (
    DatabasementAuditPlugin,
    is_databasement_version_vulnerable,
    parse_databasement_version,
)


def test_parse_databasement_version():
    assert parse_databasement_version("1.7.12") == (1, 7, 12)
    assert parse_databasement_version("v1.7.13") == (1, 7, 13)
    assert parse_databasement_version("") is None


def test_is_databasement_version_vulnerable():
    assert is_databasement_version_vulnerable((1, 7, 12))[0] is True
    assert is_databasement_version_vulnerable((1, 7, 13))[0] is False


def test_databasement_run_audit():
    res_v = DatabasementAuditPlugin("https://backups.example.local", {"databasement_version": "1.7.12"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert "CVE-2026-138223" in res_v["cve"]

    res_ok = DatabasementAuditPlugin("https://backups.example.local", {"databasement_version": "1.7.13"}).run_audit()
    assert res_ok["status"] == "OK"
