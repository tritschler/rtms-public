import json
from unittest.mock import MagicMock, patch

from plugins.quantum_catdv.quantum_catdv_cve_2026_156441_audit import (
    QuantumCatdvAuditPlugin,
    evaluate_catdv_version,
    parse_catdv_version,
)


def test_parse_catdv_version():
    assert parse_catdv_version("10.8.0") == (10, 8, 0)
    assert parse_catdv_version("Quantum CatDV Server 10.8.0") == (10, 8, 0)
    assert parse_catdv_version("Square Box CatDV Server v10.7.3") == (10, 7, 3)
    assert parse_catdv_version('{"serverVersion": "10.8.1"}') == (10, 8, 1)
    assert parse_catdv_version("") is None


def test_evaluate_catdv_version():
    assert evaluate_catdv_version(10, 8, 0)[0] is True
    assert evaluate_catdv_version(10, 7, 9)[0] is True
    assert evaluate_catdv_version(10, 8, 1)[0] is False
    assert evaluate_catdv_version(10, 9, 0)[0] is False


def test_quantum_catdv_run_audit_and_local_scan(tmp_path):
    res_vuln = QuantumCatdvAuditPlugin("catdv.example.local", {"version": "10.8.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-156441"
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "10.8.1"

    res_ok = QuantumCatdvAuditPlugin("catdv.example.local", {"version": "10.8.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "version.json").write_text(json.dumps({"serverVersion": "10.8.0"}), encoding="utf-8")
    res_dir = QuantumCatdvAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "10.8.0"


def test_quantum_catdv_http_probe_mocked():
    html = b"<html><title>Quantum CatDV Server</title><footer>CatDV Server 10.8.0</footer></html>"
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "CatDV-Web"}
    mock_resp.read.return_value = html
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = QuantumCatdvAuditPlugin("https://catdv.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "10.8.0"
    assert res["fixed_version"] == "10.8.1"
