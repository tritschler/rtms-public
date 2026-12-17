from unittest.mock import MagicMock, patch

from plugins.cisco_asa_ftd.cisco_asa_ftd_cve_2026_131524_audit import (
    CiscoASAFTDAuditPlugin,
    evaluate_cisco_asa_ftd_version,
    parse_cisco_asa_ftd_version,
)


def test_parse_cisco_asa_ftd_version():
    assert parse_cisco_asa_ftd_version("9.20(4)34") == (9, 20, 4, 34, "asa")
    assert parse_cisco_asa_ftd_version("ASA 9.24(1)155") == (9, 24, 1, 155, "asa")
    assert parse_cisco_asa_ftd_version("9.18.4.135") == (9, 18, 4, 135, "asa")
    assert parse_cisco_asa_ftd_version("FTD 7.4.7") == (7, 4, 7, 0, "ftd")
    assert parse_cisco_asa_ftd_version("10.0.0") == (10, 0, 0, 0, "ftd")
    assert parse_cisco_asa_ftd_version("") is None


def test_evaluate_cisco_asa_ftd_version():
    # Vulnerable ASA versions
    assert evaluate_cisco_asa_ftd_version(9, 16, 4, 92, "asa")[0] is True
    assert evaluate_cisco_asa_ftd_version(9, 18, 4, 135, "asa")[0] is True
    assert evaluate_cisco_asa_ftd_version(9, 20, 4, 235, "asa")[0] is True
    assert evaluate_cisco_asa_ftd_version(9, 22, 3, 5, "asa")[0] is True
    assert evaluate_cisco_asa_ftd_version(9, 24, 1, 155, "asa")[0] is True
    # Patched ASA versions
    assert evaluate_cisco_asa_ftd_version(9, 20, 4, 236, "asa")[0] is False
    assert evaluate_cisco_asa_ftd_version(9, 24, 1, 156, "asa")[0] is False

    # Vulnerable FTD versions
    assert evaluate_cisco_asa_ftd_version(7, 0, 9, 0, "ftd")[0] is True
    assert evaluate_cisco_asa_ftd_version(7, 2, 11, 0, "ftd")[0] is True
    assert evaluate_cisco_asa_ftd_version(7, 4, 7, 0, "ftd")[0] is True
    assert evaluate_cisco_asa_ftd_version(7, 7, 11, 0, "ftd")[0] is True
    assert evaluate_cisco_asa_ftd_version(10, 0, 0, 0, "ftd")[0] is True
    # Patched FTD versions
    assert evaluate_cisco_asa_ftd_version(7, 4, 8, 0, "ftd")[0] is False
    assert evaluate_cisco_asa_ftd_version(7, 7, 12, 0, "ftd")[0] is False
    assert evaluate_cisco_asa_ftd_version(10, 0, 1, 0, "ftd")[0] is False


def test_cisco_asa_ftd_run_audit():
    res_asa = CiscoASAFTDAuditPlugin("fw01.example.local", {"version": "ASA 9.20(4)34"}).run_audit()
    assert res_asa["status"] == "Vulnerable"
    assert res_asa["cve"] == ["CVE-2026-131524"]
    assert res_asa["cvss"] == 10.0
    assert res_asa["product"] == "ASA"

    res_ftd = CiscoASAFTDAuditPlugin("ftd01.example.local", {"version": "FTD 7.4.7"}).run_audit()
    assert res_ftd["status"] == "Vulnerable"
    assert res_ftd["product"] == "FTD"

    res_ok = CiscoASAFTDAuditPlugin("fw02.example.local", {"version": "9.24.1.156"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = CiscoASAFTDAuditPlugin("fw03.example.local", {"version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_cisco_asa_ftd_passive_portal_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.__enter__.return_value = mock_resp
    mock_resp.headers = {"Server": "Cisco Adaptive Security Appliance"}
    mock_resp.read.return_value = b"<html><title>SSL VPN Service</title><form action='/+CSCOE+/logon.html'></form></html>"

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = CiscoASAFTDAuditPlugin("https://vpn.example.local").run_audit()
    assert res["status"] == "Inconclusive"
    assert res["vpn_portal_detected"] is True
    assert res["severity"] == "HIGH"
