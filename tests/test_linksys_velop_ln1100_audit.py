import json
from unittest.mock import MagicMock, patch

from plugins.linksys_velop_ln1100.linksys_velop_ln1100_cve_2026_156256_audit import (
    LinksysVelopLn1100AuditPlugin,
    evaluate_linksys_ln1100_version,
    parse_linksys_ln1100_version,
)


def test_parse_linksys_ln1100_version():
    assert parse_linksys_ln1100_version("1.0.9.216616") == ("LN1100", 1, 0, 9, 216616)
    assert parse_linksys_ln1100_version("Linksys Velop LN1100 1.0.8.216033") == (
        "LN1100",
        1,
        0,
        8,
        216033,
    )
    assert parse_linksys_ln1100_version("modelNumber=LN1100\nfirmwareVersion=1.0.1.213146") == (
        "LN1100",
        1,
        0,
        1,
        213146,
    )
    assert parse_linksys_ln1100_version(
        json.dumps({"model": "LN1100", "firmwareVersion": "1.0.9.216616"})
    ) == ("LN1100", 1, 0, 9, 216616)
    assert parse_linksys_ln1100_version("") is None


def test_evaluate_linksys_ln1100_version():
    assert evaluate_linksys_ln1100_version("LN1100", 1, 0, 9, 216616)[0] is True
    assert evaluate_linksys_ln1100_version("LN1100", 1, 0, 8, 216033)[0] is True
    assert evaluate_linksys_ln1100_version("LN1100", 1, 0, 1, 213146)[0] is True
    assert evaluate_linksys_ln1100_version("LN1100", 1, 0, 10, 220000)[0] is False
    assert evaluate_linksys_ln1100_version("MX4200", 1, 0, 9, 216616)[0] is False


def test_linksys_velop_ln1100_run_audit_and_local_scan(tmp_path):
    res_vuln = LinksysVelopLn1100AuditPlugin(
        "192.168.1.1", {"version": "1.0.9.216616"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert "CVE-2026-156256" in res_vuln["cve"]
    assert len(res_vuln["cve"]) == 7
    assert res_vuln["cvss"] == 10.0

    res_ok = LinksysVelopLn1100AuditPlugin(
        "192.168.1.1", {"version": "1.0.10.220000"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "device_info.json").write_text(
        json.dumps({"model": "LN1100", "firmwareVersion": "1.0.8.216033"}),
        encoding="utf-8",
    )
    res_dir = LinksysVelopLn1100AuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.0.8.216033"


def test_linksys_velop_ln1100_http_probe_mocked():
    body = b"modelNumber=LN1100\nfirmwareVersion=1.0.9.216616\n"
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "lighttpd"}
    mock_resp.read.return_value = body
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = LinksysVelopLn1100AuditPlugin("https://router.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_model"] == "LN1100"
    assert res["detected_version"] == "1.0.9.216616"
