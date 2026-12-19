import json
from unittest.mock import MagicMock, patch

from plugins.hpe_ilo.hpe_ilo_cve_2026_155706_audit import (
    HpeIloAuditPlugin,
    evaluate_ilo_version,
    parse_ilo_version,
)


def test_parse_ilo_version():
    assert parse_ilo_version("iLO 5 3.22") == ("ilo5", 3, 22, 0)
    assert parse_ilo_version("HPE iLO 6 v1.79") == ("ilo6", 1, 79, 0)
    assert parse_ilo_version("Integrated Lights-Out 7 1.25.02") == ("ilo7", 1, 25, 2)
    assert parse_ilo_version("3.22") == ("ilo5", 3, 22, 0)
    assert parse_ilo_version("1.79", generation_hint="6") == ("ilo6", 1, 79, 0)
    assert parse_ilo_version("<RIMP><HSI><PN>Integrated Lights-Out 5 (iLO 5)</PN></HSI><MP><FWRI>3.21</FWRI></MP></RIMP>") == ("ilo5", 3, 21, 0)
    assert parse_ilo_version("") is None


def test_evaluate_ilo_version():
    # Vulnerable across iLO 5, 6, 7
    assert evaluate_ilo_version("ilo5", 3, 22, 0)[0] is True
    assert evaluate_ilo_version("ilo6", 1, 79, 0)[0] is True
    assert evaluate_ilo_version("ilo7", 1, 25, 2)[0] is True

    # Patched across iLO 5, 6, 7
    assert evaluate_ilo_version("ilo5", 3, 23, 0)[0] is False
    assert evaluate_ilo_version("ilo6", 1, 80, 0)[0] is False
    assert evaluate_ilo_version("ilo7", 1, 27, 0)[0] is False

    # Ambiguous without generation
    assert evaluate_ilo_version("", 1, 25, 0)[0] is None


def test_ilo_run_audit_and_local_scan(tmp_path):
    res_v = HpeIloAuditPlugin("ilo.example.local", {"version": "1.79", "generation": "6"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == "CVE-2026-155706"
    assert res_v["cvss"] == 9.2
    assert res_v["fixed_version"] == "1.80"

    res_ok = HpeIloAuditPlugin("ilo.example.local", {"version": "1.27", "generation": "7"}).run_audit()
    assert res_ok["status"] == "OK"

    res_amb = HpeIloAuditPlugin("ilo.example.local", {"version": "1.25"}).run_audit()
    assert res_amb["status"] == "Inconclusive"

    redfish_payload = {
        "RedfishVersion": "1.15.0",
        "Oem": {"Hpe": {"Manager": [{"ManagerType": "iLO 6", "ManagerFirmwareVersion": "1.75"}]}},
    }
    (tmp_path / "redfish.json").write_text(json.dumps(redfish_payload), encoding="utf-8")
    (tmp_path / "inventory.yml").write_text("ipmi_over_lan: enabled\n", encoding="utf-8")
    res_dir = HpeIloAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_generation"] == "HPE iLO 6"
    assert res_dir["detected_version"] == "1.75"
    assert res_dir["config_indicators"]["ipmi_over_lan"] == "enabled"


def test_ilo_redfish_probe_mocked():
    payload = json.dumps(
        {"Oem": {"Hpe": {"Manager": [{"ManagerType": "iLO 7", "ManagerFirmwareVersion": "1.25.02"}]}}}
    ).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "HPE-iLO-Server/1.0"}
    mock_resp.read.return_value = payload
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = HpeIloAuditPlugin("https://ilo7.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_generation"] == "HPE iLO 7"
    assert res["detected_version"] == "1.25.02"
    assert res["fixed_version"] == "1.27"
