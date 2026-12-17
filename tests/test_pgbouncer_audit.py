from unittest.mock import MagicMock, patch

from plugins.pgbouncer.pgbouncer_cve_2026_145683_audit import (
    PgBouncerAuditPlugin,
    evaluate_pgbouncer_version,
    parse_pgbouncer_version,
)


def test_parse_pgbouncer_version():
    assert parse_pgbouncer_version("1.26.1") == (1, 26, 1)
    assert parse_pgbouncer_version("PgBouncer 1.25.0") == (1, 25, 0)
    assert parse_pgbouncer_version("image: edoburu/pgbouncer:v1.24.1-p0") == (1, 24, 1)
    assert parse_pgbouncer_version("1.26.2") == (1, 26, 2)
    assert parse_pgbouncer_version("") is None


def test_evaluate_pgbouncer_version():
    # 1.26.1 -> all 4 CVEs
    vuln, cves, cvss, fixed, _ = evaluate_pgbouncer_version(1, 26, 1)
    assert vuln is True
    assert cves == ["CVE-2026-145683", "CVE-2026-145680", "CVE-2026-145679", "CVE-2026-145678"]
    assert cvss == 9.9
    assert fixed == "1.26.2"

    # 1.24.0 -> 3 CVEs (not 145679 which starts at 1.25.0)
    vuln, cves, cvss, _, _ = evaluate_pgbouncer_version(1, 24, 0)
    assert vuln is True
    assert cves == ["CVE-2026-145683", "CVE-2026-145680", "CVE-2026-145678"]
    assert cvss == 9.9

    # 1.5.5 -> 2 CVEs (145683 & 145680 only)
    vuln, cves, _, _, _ = evaluate_pgbouncer_version(1, 5, 5)
    assert vuln is True
    assert cves == ["CVE-2026-145683", "CVE-2026-145680"]

    # 1.26.2 -> Patched
    vuln, cves, _, _, _ = evaluate_pgbouncer_version(1, 26, 2)
    assert vuln is False
    assert cves == []


def test_pgbouncer_run_audit_and_local_scan(tmp_path):
    res_v = PgBouncerAuditPlugin("db-pool.example.local", {"version": "1.26.1"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 4
    assert res_v["cvss"] == 9.9

    res_ok = PgBouncerAuditPlugin("db-pool.example.local", {"version": "1.26.2"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = PgBouncerAuditPlugin("db-pool.example.local", {"version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  pgbouncer:\n    image: bitnami/pgbouncer:1.25.1\n",
        encoding="utf-8",
    )
    (tmp_path / "pgbouncer.ini").write_text(
        "[pgbouncer]\npool_mode = transaction\nauth_type = hba\n",
        encoding="utf-8",
    )
    res_dir = PgBouncerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.25.1"
    assert res_dir["config_indicators"]["pool_mode"] == "transaction"


def test_pgbouncer_tcp_probe_mocked():
    mock_sock = MagicMock()
    mock_sock.recv.return_value = b"S"
    with patch("socket.create_connection", return_value=mock_sock):
        res = PgBouncerAuditPlugin("10.0.0.10", {"port": 6432}).run_audit()
    assert res["status"] == "Inconclusive"
    assert res["service_responsive"] is True
    assert res["severity"] == "MEDIUM"
