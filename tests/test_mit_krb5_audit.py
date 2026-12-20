import json
from unittest.mock import MagicMock, patch

from plugins.mit_krb5.mit_krb5_cve_2026_155441_audit import (
    MitKrb5AuditPlugin,
    evaluate_krb5_version,
    parse_krb5_version,
)


def test_parse_krb5_version():
    assert parse_krb5_version("1.22.4") == (1, 22, 4)
    assert parse_krb5_version("krb5-1.22.4") == (1, 22, 4)
    assert parse_krb5_version("MIT krb5 release 1.22.5") == (1, 22, 5)
    assert parse_krb5_version("krb5-admin-server 1.22.4-1ubuntu1") == (1, 22, 4)
    assert parse_krb5_version('{"krb5_version": "1.22.4"}') == (1, 22, 4)
    assert parse_krb5_version("") is None


def test_evaluate_krb5_version():
    assert evaluate_krb5_version(1, 22, 4)[0] is True
    assert evaluate_krb5_version(1, 22, 5)[0] is False
    assert evaluate_krb5_version(1, 22, 3)[0] is False
    assert evaluate_krb5_version(1, 23, 0)[0] is False


def test_mit_krb5_run_audit_and_local_scan(tmp_path):
    res_vuln = MitKrb5AuditPlugin("kdc.example.local", {"version": "1.22.4"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-155441"
    assert res_vuln["cvss"] == 9.9
    assert res_vuln["fixed_version"] == "1.22.5"

    res_ok = MitKrb5AuditPlugin("kdc.example.local", {"version": "1.22.5"}).run_audit()
    assert res_ok["status"] == "OK"

    res_older = MitKrb5AuditPlugin("kdc.example.local", {"version": "1.21.3"}).run_audit()
    assert res_older["status"] == "OK"

    (tmp_path / "inventory.json").write_text(json.dumps({"krb5_version": "1.22.4"}), encoding="utf-8")
    (tmp_path / "kdc.conf").write_text("[realms]\nEXAMPLE.COM = {\n  kadmind_port = 749\n}\n", encoding="utf-8")
    res_dir = MitKrb5AuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.22.4"
    assert res_dir["config_indicators"]["kadmind_service"] == "configured"


def test_mit_krb5_passive_tcp_probe_mocked():
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    with patch("socket.create_connection", return_value=mock_sock):
        res = MitKrb5AuditPlugin("kdc.example.local").run_audit()
    assert res["status"] == "Inconclusive"
    assert 749 in res["open_ports"]
    assert res["severity"] == "MEDIUM"
