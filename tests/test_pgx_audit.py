from unittest.mock import MagicMock, patch

from plugins.pgx.pgx_cve_2026_160082_audit import (
    PgxAuditPlugin,
    evaluate_pgx_version,
    parse_pgx_version,
)


def test_parse_pgx_version():
    assert parse_pgx_version("5.13.0") == (5, 13, 0, ())
    assert parse_pgx_version("v5.14.0") == (5, 14, 0, ())
    assert parse_pgx_version("require github.com/jackc/pgx/v5 v5.9.1") == (5, 9, 1, ())
    assert parse_pgx_version("pkg:golang/github.com/jackc/pgx/v5@v5.7.2") == (5, 7, 2, ())
    assert parse_pgx_version("") is None


def test_evaluate_pgx_version():
    assert evaluate_pgx_version((4, 18, 3, ()))[0] is False
    assert evaluate_pgx_version((5, 0, 0, ()))[0] is True
    assert evaluate_pgx_version((5, 13, 9, ()))[0] is True
    assert evaluate_pgx_version((5, 14, 0, ("rc", 1)))[0] is True
    assert evaluate_pgx_version((5, 14, 0, ()))[0] is False
    assert evaluate_pgx_version((5, 15, 0, ()))[0] is False


def test_pgx_run_audit_and_local_scan(tmp_path):
    res_vuln = PgxAuditPlugin("go-svc.example.local", {"version": "5.13.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160082"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "5.14.0"

    res_ok = PgxAuditPlugin("go-svc.example.local", {"version": "5.14.0"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "go.mod").write_text(
        "module example.com/svc\n\ngo 1.24\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.11.0\n)\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgres://app@db.internal:5432/prod?sslmode=verify-ca\n",
        encoding="utf-8",
    )
    res_dir = PgxAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "5.11.0"
    assert res_dir["fixed_version"] == "5.14.0"
    assert res_dir["config_indicators"]["sslmode_verify_ca_detected"] == "true"
    assert res_dir["config_indicators"]["sslrootcert_missing_in_config"] == "true"


def test_pgx_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = (
        b'{"components":[{"name":"github.com/jackc/pgx/v5","purl":"pkg:golang/github.com/jackc/pgx/v5@v5.12.1"}]}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = PgxAuditPlugin("https://service.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "5.12.1"
    assert res["fixed_version"] == "5.14.0"
