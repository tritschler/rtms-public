from unittest.mock import MagicMock, patch

from plugins.pexip_infinity.pexip_infinity_cve_2026_138599_audit import (
    PexipInfinityAuditPlugin,
    evaluate_pexip_version,
    parse_pexip_version,
)


def test_parse_pexip_version():
    assert parse_pexip_version("41.1") == (41, 1, 0, ())
    assert parse_pexip_version("v42.0") == (42, 0, 0, ())
    assert parse_pexip_version('{"version": "41.1.0 (84512.0.0)", "pexip": true}') == (41, 1, 0, ())
    assert parse_pexip_version("Pexip Infinity 42.1") == (42, 1, 0, ())
    assert parse_pexip_version("") is None


def test_evaluate_pexip_version():
    assert evaluate_pexip_version((40, 2, 0, ()))[0] is True
    assert evaluate_pexip_version((41, 1, 0, ()))[0] is True
    assert evaluate_pexip_version((41, 2, 0, ("rc", 1)))[0] is True
    assert evaluate_pexip_version((41, 2, 0, ()))[0] is False
    assert evaluate_pexip_version((41, 3, 1, ()))[0] is False
    assert evaluate_pexip_version((42, 0, 0, ()))[0] is True
    assert evaluate_pexip_version((42, 0, 1, ()))[0] is True
    assert evaluate_pexip_version((42, 1, 0, ()))[0] is False


def test_pexip_run_audit_and_local_scan(tmp_path):
    res_vuln_41 = PexipInfinityAuditPlugin("conf.example.local", {"version": "41.1"}).run_audit()
    assert res_vuln_41["status"] == "Vulnerable"
    assert res_vuln_41["cve"] == ["CVE-2026-138599"]
    assert res_vuln_41["cvss"] == 9.8

    res_vuln_42 = PexipInfinityAuditPlugin("conf.example.local", {"version": "42.0"}).run_audit()
    assert res_vuln_42["status"] == "Vulnerable"
    assert res_vuln_42["fixed_version"] == "42.1"

    res_ok = PexipInfinityAuditPlugin("conf.example.local", {"version": "42.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "inventory.json").write_text(
        '{"product": "Pexip Infinity", "pexip_version": "42.0", "role": "Conferencing Node"}',
        encoding="utf-8",
    )
    res_dir = PexipInfinityAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "42.0.0"
    assert res_dir["config_indicators"]["pexip_conferencing_node_detected"] == "true"


def test_pexip_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Pexip", "Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"objects": [{"version": "41.1.0 (84512.0.0)", "node_type": "worker_vm"}]}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = PexipInfinityAuditPlugin("https://conf.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "41.1.0"
    assert res["config_indicators"]["pexip_conferencing_node_detected"] == "true"
