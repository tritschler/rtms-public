from unittest.mock import MagicMock, patch

from plugins.omada_controller.omada_controller_cve_2026_126502_audit import (
    OmadaControllerAuditPlugin,
    evaluate_omada_version,
    parse_omada_version,
)


def test_parse_omada_version():
    assert parse_omada_version("6.4.0.52", platform_hint="linux") == ("linux", (6, 4, 0, 52))
    assert parse_omada_version("Omada Software Controller Windows 6.3.0.111") == (
        "windows",
        (6, 3, 0, 111),
    )
    assert parse_omada_version("OC300 1.37.11") == ("oc300", (1, 37, 11, 0))
    assert parse_omada_version('{"result": {"controllerVer": "6.4.0.52", "type": "Linux"}}') == (
        "linux",
        (6, 4, 0, 52),
    )
    assert parse_omada_version("") is None


def test_evaluate_omada_version():
    assert evaluate_omada_version((6, 3, 0, 110), "windows")[0] is True
    assert evaluate_omada_version((6, 3, 0, 111), "windows")[0] is False
    assert evaluate_omada_version((6, 4, 0, 52), "linux")[0] is True
    assert evaluate_omada_version((6, 4, 0, 53), "linux")[0] is False
    assert evaluate_omada_version((1, 8, 11, 0), "oc220v1")[0] is True
    assert evaluate_omada_version((1, 8, 12, 0), "oc220v1")[0] is False
    assert evaluate_omada_version((2, 7, 11, 0), "oc220v2")[0] is True
    assert evaluate_omada_version((2, 7, 12, 0), "oc220v2")[0] is False
    assert evaluate_omada_version((1, 37, 11, 0), "oc300")[0] is True
    assert evaluate_omada_version((1, 37, 12, 0), "oc300")[0] is False
    assert evaluate_omada_version((1, 15, 11, 0), "oc400")[0] is True
    assert evaluate_omada_version((1, 15, 12, 0), "oc400")[0] is False


def test_omada_run_audit_and_local_scan(tmp_path):
    res_vuln = OmadaControllerAuditPlugin(
        "omada.example.local", {"version": "6.4.0.52", "platform": "linux"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-126502"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "6.4.0.53"

    res_ok = OmadaControllerAuditPlugin(
        "omada-win.example.local", {"version": "6.3.0.111", "platform": "windows"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "omada.properties").write_text(
        "omada_version=1.37.11\nmodel=OC300\n",
        encoding="utf-8",
    )
    res_dir = OmadaControllerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.37.11"
    assert res_dir["detected_platform"] == "oc300"
    assert res_dir["fixed_version"] == "1.37.12"


def test_omada_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Omada"}
    mock_resp.read.return_value = b'{"errorCode": 0, "result": {"controllerVer": "6.4.0.52", "omada": true}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OmadaControllerAuditPlugin("omada.example.local", {"port": 8043}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "6.4.0.52"
