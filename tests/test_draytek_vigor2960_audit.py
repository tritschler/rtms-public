import json
from unittest.mock import MagicMock, patch

from plugins.draytek_vigor2960.draytek_vigor2960_cve_2026_155969_audit import (
    DraytekVigor2960AuditPlugin,
    evaluate_vigor2960_version,
    parse_vigor2960_version,
)


def test_parse_vigor2960_version():
    assert parse_vigor2960_version("1.5.1.6") == ("Vigor2960", 1, 5, 1, 6)
    assert parse_vigor2960_version("DrayTek Vigor2960 1.5.1.6") == ("Vigor2960", 1, 5, 1, 6)
    assert parse_vigor2960_version("Vigor 2960 Firmware Version: v1.5.1.7") == ("Vigor2960", 1, 5, 1, 7)
    assert parse_vigor2960_version('{"model": "Vigor2960", "firmware_version": "1.5.1.6"}') == (
        "Vigor2960",
        1,
        5,
        1,
        6,
    )
    assert parse_vigor2960_version("") is None


def test_evaluate_vigor2960_version():
    assert evaluate_vigor2960_version("Vigor2960", 1, 5, 1, 6)[0] is True
    assert evaluate_vigor2960_version("Vigor2960", 1, 5, 1, 5)[0] is True
    assert evaluate_vigor2960_version("Vigor2960", 1, 5, 1, 7)[0] is False
    assert evaluate_vigor2960_version("Vigor2960", 1, 5, 2, 0)[0] is False
    assert evaluate_vigor2960_version("Vigor3910", 1, 5, 1, 6)[0] is False


def test_vigor2960_run_audit_and_local_scan(tmp_path):
    res_vuln = DraytekVigor2960AuditPlugin("gw.example.local", {"version": "1.5.1.6"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert "CVE-2026-155969" in res_vuln["cve"]
    assert res_vuln["cvss"] == 9.4
    assert res_vuln["fixed_version"] == "1.5.1.7"

    res_ok = DraytekVigor2960AuditPlugin("gw.example.local", {"version": "1.5.1.7"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "device_info.json").write_text(
        json.dumps({"model": "Vigor2960", "firmware_version": "1.5.1.6"}),
        encoding="utf-8",
    )
    res_dir = DraytekVigor2960AuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.5.1.6"


def test_vigor2960_http_probe_mocked():
    html = b"<html><title>DrayTek Vigor2960</title><body>Firmware Version: 1.5.1.6</body></html>"
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "DrayTek-WebUI"}
    mock_resp.read.return_value = html
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = DraytekVigor2960AuditPlugin("https://vigor.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_model"] == "Vigor2960"
    assert res["detected_version"] == "1.5.1.6"
    assert res["fixed_version"] == "1.5.1.7"
