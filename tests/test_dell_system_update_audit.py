from unittest.mock import MagicMock, patch

from plugins.dell_system_update.dell_system_update_cve_2026_128955_audit import (
    DellSystemUpdateAuditPlugin,
    evaluate_dsu_version,
    parse_dsu_version,
)


def test_parse_dsu_version():
    assert parse_dsu_version("2.3.0.1") == (2, 3, 0, 1)
    assert parse_dsu_version("v2.3.0.2") == (2, 3, 0, 2)
    assert parse_dsu_version("Dell System Update 2.2.0") == (2, 2, 0, 0)
    assert parse_dsu_version('{"dsu_version":"2.3.0.2"}') == (2, 3, 0, 2)
    assert parse_dsu_version("") is None


def test_evaluate_dsu_version():
    assert evaluate_dsu_version(2, 1, 0, 0)[0] is True
    assert evaluate_dsu_version(2, 3, 0, 1)[0] is True
    assert evaluate_dsu_version(2, 3, 0, 2)[0] is False
    assert evaluate_dsu_version(2, 4, 0, 0)[0] is False


def test_dsu_run_audit_and_local_scan(tmp_path):
    res_vuln = DellSystemUpdateAuditPlugin("srv-dell-01", {"version": "2.3.0.1"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-128955"]
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "2.3.0.2"

    res_ok = DellSystemUpdateAuditPlugin("srv-dell-01", {"version": "2.3.0.2"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "rpm_qa.txt").write_text("dell-system-update-2.2.1.0-1.x86_64\n", encoding="utf-8")
    res_dir = DellSystemUpdateAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2.2.1.0"
    assert res_dir["fixed_version"] == "2.3.0.2"


def test_dsu_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"product":"Dell System Update","dsu_version":"2.3.0.0"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = DellSystemUpdateAuditPlugin("https://srv-dell-01.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2.3.0.0"
    assert res["fixed_version"] == "2.3.0.2"
