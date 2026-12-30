from unittest.mock import MagicMock, patch

from plugins.draytek_vigorap.draytek_vigorap_cve_2026_89014_audit import (
    DraytekVigorAPAuditPlugin,
    evaluate_vigorap_version,
    parse_vigorap_version,
)


def test_parse_vigorap_version():
    assert parse_vigorap_version("5.1.1") == ("VigorAP", (5, 1, 1))
    assert parse_vigorap_version("DrayTek VigorAP 905 5.1.1") == ("VigorAP 905", (5, 1, 1))
    assert parse_vigorap_version("VigorAP 962C DrayOS5 v5.1.2") == ("VigorAP 962C", (5, 1, 2))
    assert parse_vigorap_version('{"model": "VigorAP 805", "firmware_version": "5.1.0"}') == (
        "VigorAP 805",
        (5, 1, 0),
    )
    assert parse_vigorap_version("") is None


def test_evaluate_vigorap_version():
    assert evaluate_vigorap_version("VigorAP 805", (5, 1, 1))[0] is True
    assert evaluate_vigorap_version("VigorAP 905", (5, 1, 2))[0] is False
    assert evaluate_vigorap_version("VigorAP 962C", (5, 0, 9))[0] is True
    assert evaluate_vigorap_version("VigorAP 903", (1, 4, 8))[0] is False


def test_vigorap_run_audit_and_local_scan(tmp_path):
    res_vuln = DraytekVigorAPAuditPlugin(
        "ap.example.local", {"version": "VigorAP 905 5.1.1"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-89014", "CVE-2026-89015"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["detected_model"] == "VigorAP 905"
    assert res_vuln["fixed_version"] == "5.1.2"

    res_ok = DraytekVigorAPAuditPlugin(
        "ap.example.local", {"version": "5.1.2", "model": "VigorAP 962C"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "device_info.json").write_text(
        '{"model": "VigorAP 805", "firmware_version": "5.1.1"}',
        encoding="utf-8",
    )
    res_dir = DraytekVigorAPAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_model"] == "VigorAP 805"
    assert res_dir["detected_version"] == "5.1.1"


def test_vigorap_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "DrayTek"}
    mock_resp.read.return_value = b"<title>DrayTek VigorAP 905</title><div>DrayOS5 5.1.1</div>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = DraytekVigorAPAuditPlugin("ap.example.local", {"port": 443}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_model"] == "VigorAP 905"
    assert res["detected_version"] == "5.1.1"
