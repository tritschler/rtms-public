from plugins.oracle_database_cpu.oracle_database_cpu_cve_2026_127507_audit import (
    OracleDatabaseCPUAuditPlugin,
    evaluate_oracle_db_version,
    parse_oracle_db_version,
)


def test_parse_oracle_db_version():
    assert parse_oracle_db_version("19.32") == (19, 32, 0, 0, "db")
    assert parse_oracle_db_version("23.26.4") == (23, 26, 4, 0, "db")
    assert parse_oracle_db_version("26.9.4.1-26ai") == (26, 9, 4, 1, "adbs")
    assert parse_oracle_db_version("Oracle Database 21.24") == (21, 24, 0, 0, "db")
    assert parse_oracle_db_version("") is None


def test_evaluate_oracle_db_version():
    # 19.32 -> both XML DB (9.8) & Oracle Text (9.9)
    assert evaluate_oracle_db_version(19, 32)[:3] == (True, ["CVE-2026-127507", "CVE-2026-127506"], 9.9)
    # 19.33 -> Oracle Text (9.9) only
    assert evaluate_oracle_db_version(19, 33)[:3] == (True, ["CVE-2026-127506"], 9.9)
    # 19.34 -> OK
    assert evaluate_oracle_db_version(19, 34)[0] is False
    # 23.26.3 -> both
    assert evaluate_oracle_db_version(23, 26, 3)[:3] == (True, ["CVE-2026-127507", "CVE-2026-127506"], 9.9)
    # 23.26.4 -> Oracle Text only
    assert evaluate_oracle_db_version(23, 26, 4)[:3] == (True, ["CVE-2026-127506"], 9.9)
    # 23.26.5 -> OK
    assert evaluate_oracle_db_version(23, 26, 5)[0] is False
    # ADBS 26.9.4.2 -> CVE-2026-127505 (9.1)
    assert evaluate_oracle_db_version(26, 9, 4, 2, "adbs")[:3] == (True, ["CVE-2026-127505"], 9.1)
    assert evaluate_oracle_db_version(26, 9, 4, 3, "adbs")[0] is False


def test_oracle_database_cpu_run_audit():
    res_db = OracleDatabaseCPUAuditPlugin("db01.example.local", {"oracle_version": "19.32"}).run_audit()
    assert res_db["status"] == "Vulnerable"
    assert res_db["cve"] == ["CVE-2026-127507", "CVE-2026-127506"]
    assert res_db["cvss"] == 9.9

    res_adbs = OracleDatabaseCPUAuditPlugin("adbs01.example.local", {"oracle_version": "26.9.4.1-26ai"}).run_audit()
    assert res_adbs["status"] == "Vulnerable"
    assert res_adbs["cve"] == ["CVE-2026-127505"]
    assert res_adbs["cvss"] == 9.1

    res_ok = OracleDatabaseCPUAuditPlugin("db02.example.local", {"oracle_version": "19.34"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = OracleDatabaseCPUAuditPlugin("db03.example.local", {"oracle_version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"
