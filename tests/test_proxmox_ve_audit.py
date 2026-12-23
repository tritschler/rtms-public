from unittest.mock import MagicMock, patch

from plugins.proxmox_ve.proxmox_ve_cve_2026_158251_audit import (
    ProxmoxVeSdnAuditPlugin,
    evaluate_libpve_network_version,
    parse_libpve_network_version,
)


def test_parse_libpve_network_version():
    assert parse_libpve_network_version("1.6.15") == (1, 6, 15)
    assert parse_libpve_network_version("libpve-network-api-perl: 1.6.16") == (1, 6, 16)
    dpkg_sample = (
        "Package: pve-manager\nVersion: 8.2.7\n\n"
        "Package: libpve-network-api-perl\nStatus: install ok installed\nVersion: 1.6.14\n"
    )
    assert parse_libpve_network_version(dpkg_sample) == (1, 6, 14)
    assert parse_libpve_network_version('{"libpve-network-api-perl": "1.6.15"}') == (1, 6, 15)
    assert parse_libpve_network_version("") is None


def test_evaluate_libpve_network_version():
    assert evaluate_libpve_network_version(1, 6, 15)[0] is True
    assert evaluate_libpve_network_version(1, 5, 2)[0] is True
    assert evaluate_libpve_network_version(1, 6, 16)[0] is False
    assert evaluate_libpve_network_version(1, 7, 0)[0] is False


def test_proxmox_run_audit_and_local_scan(tmp_path):
    res_vuln = ProxmoxVeSdnAuditPlugin("pve.example.local", {"version": "1.6.15"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-158251"]
    assert res_vuln["cvss"] == 9.4
    assert res_vuln["fixed_version"] == "1.6.16"

    res_ok = ProxmoxVeSdnAuditPlugin("pve.example.local", {"version": "1.6.16"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "status").write_text(
        "Package: libpve-network-api-perl\nStatus: install ok installed\nVersion: 1.6.12\n",
        encoding="utf-8",
    )
    (tmp_path / "sdn").mkdir()
    (tmp_path / "sdn" / "subnets.cfg").write_text("subnet: 10.0.0.0/24\n", encoding="utf-8")
    res_dir = ProxmoxVeSdnAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "1.6.12"
    assert res_dir["config_indicators"]["sdn_subnets_cfg"] == "present"


def test_proxmox_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "pve-api-daemon/3.0"}
    mock_resp.read.return_value = b'{"data":{"version":"8.2.7","release":"8.2","repoid":"c3928077"}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ProxmoxVeSdnAuditPlugin("https://pve.example.local:8006").run_audit()
    assert res["status"] == "Inconclusive"
    assert res["service_responsive"] is True
    assert res["detected_pve_version"] == "8.2.7"
