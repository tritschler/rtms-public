from unittest.mock import MagicMock, patch

from plugins.unifi_os.unifi_os_cve_2026_162355_audit import (
    UniFiOSComplianceAuditPlugin,
    evaluate_unifi_os_version,
    parse_unifi_os_version,
)


def test_parse_unifi_os_version():
    assert parse_unifi_os_version("6.1.12") == ("appliance", (6, 1, 12))
    assert parse_unifi_os_version("UniFi OS 6.1.13") == ("appliance", (6, 1, 13))
    assert parse_unifi_os_version("UniFi OS Server 6.0.26") == ("server", (6, 0, 26))
    assert parse_unifi_os_version("UniFi Express 7 5.2.17") == ("express7", (5, 2, 17))
    assert parse_unifi_os_version('{"product": "UniFi OS Server", "version": "6.0.27"}') == (
        "server",
        (6, 0, 27),
    )
    assert parse_unifi_os_version("") is None


def test_evaluate_unifi_os_version():
    assert evaluate_unifi_os_version((6, 1, 12), "appliance")[0] is True
    assert evaluate_unifi_os_version((6, 1, 13), "appliance")[0] is False
    assert evaluate_unifi_os_version((6, 0, 26), "server")[0] is True
    assert evaluate_unifi_os_version((6, 0, 27), "server")[0] is False
    assert evaluate_unifi_os_version((5, 2, 17), "express7")[0] is True
    assert evaluate_unifi_os_version((5, 2, 18), "express7")[0] is False


def test_unifi_os_run_audit_and_local_scan(tmp_path):
    res_vuln = UniFiOSComplianceAuditPlugin(
        "unifi.example.local", {"version": "6.1.12"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-162355", "CVE-2026-162356", "CVE-2026-162357"]
    assert res_vuln["cvss"] == 9.6
    assert res_vuln["fixed_version"] == "6.1.13"

    res_ok = UniFiOSComplianceAuditPlugin(
        "unifi-server.example.local", {"version": "6.0.27", "variant": "server"}
    ).run_audit()
    assert res_ok["status"] == "OK"
    assert res_ok["detected_variant"] == "server"

    (tmp_path / "unifi-os.json").write_text(
        '{"product": "UniFi Express 7", "unifi_os_version": "5.2.17"}',
        encoding="utf-8",
    )
    res_dir = UniFiOSComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "5.2.17"
    assert res_dir["detected_variant"] == "express7"
    assert res_dir["fixed_version"] == "5.2.18"


def test_unifi_os_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "UniFi OS"}
    mock_resp.read.return_value = b'{"product": "UniFi OS", "os_version": "6.1.12"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = UniFiOSComplianceAuditPlugin("unifi.example.local", {"port": 443}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "6.1.12"
    assert res["fixed_version"] == "6.1.13"
