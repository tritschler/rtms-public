from unittest.mock import MagicMock, patch

from plugins.rsa_auth_manager.rsa_auth_manager_cve_2026_103052_audit import (
    RSAAuthManagerAuditPlugin,
    evaluate_rsa_am_version,
    parse_rsa_am_version,
)


def test_parse_rsa_am_version():
    assert parse_rsa_am_version("8.9 P3") == (8, 9, 0, 3)
    assert parse_rsa_am_version("8.9 P4") == (8, 9, 0, 4)
    assert parse_rsa_am_version("8.8 P4") == (8, 8, 0, 4)
    assert parse_rsa_am_version("8.7 SP2 P7") == (8, 7, 2, 7)
    assert parse_rsa_am_version("RSA Authentication Manager 8.7 SP2 P8") == (8, 7, 2, 8)
    assert parse_rsa_am_version('{"version": "8.8 P5"}') == (8, 8, 0, 5)
    assert parse_rsa_am_version("") is None


def test_evaluate_rsa_am_version():
    assert evaluate_rsa_am_version(8, 6, 0, 0)[0] is True
    assert evaluate_rsa_am_version(8, 7, 1, 9)[0] is True
    assert evaluate_rsa_am_version(8, 7, 2, 7)[0] is True
    assert evaluate_rsa_am_version(8, 7, 2, 8)[0] is False
    assert evaluate_rsa_am_version(8, 8, 0, 4)[0] is True
    assert evaluate_rsa_am_version(8, 8, 0, 5)[0] is False
    assert evaluate_rsa_am_version(8, 9, 0, 3)[0] is True
    assert evaluate_rsa_am_version(8, 9, 0, 4)[0] is False


def test_rsa_am_run_audit_and_local_scan(tmp_path):
    res_vuln = RSAAuthManagerAuditPlugin("rsa.example.local", {"version": "8.9 P3"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-103052"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "8.9 P4"

    res_ok = RSAAuthManagerAuditPlugin("rsa.example.local", {"version": "8.7 SP2 P8"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "version.txt").write_text(
        "product=RSA Authentication Manager 8.8 P4\nservice=ctkip-ws\n",
        encoding="utf-8",
    )
    res_dir = RSAAuthManagerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "8.8 P4"
    assert res_dir["fixed_version"] == "8.8 P5"
    assert res_dir["config_indicators"]["ctkip_service_exposed"] == "true"


def test_rsa_am_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.read.return_value = (
        b"<html><title>RSA Authentication Manager Security Console</title>"
        b"<span>RSA Authentication Manager 8.7 SP2 P7</span></html>"
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = RSAAuthManagerAuditPlugin("https://rsa.example.local:7004").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "8.7 SP2 P7"
    assert res["fixed_version"] == "8.7 SP2 P8"
