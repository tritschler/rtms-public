from unittest.mock import MagicMock, patch

from plugins.canonical_lxd_host_escape.canonical_lxd_host_escape_cve_2026_153047_audit import (
    LXD_HOST_ESCAPE_CVES,
    CanonicalLxdHostEscapeAuditPlugin,
    evaluate_lxd_host_version,
    parse_lxd_host_version,
)


def test_parse_lxd_host_version():
    assert parse_lxd_host_version("5.0.13") == (5, 0, 13)
    assert parse_lxd_host_version("5.21.12") == (5, 21, 12)
    assert parse_lxd_host_version("6.10.3") == (6, 10, 3)
    assert parse_lxd_host_version('{"environment": {"server_version": "5.21.11"}}') == (5, 21, 11)
    assert parse_lxd_host_version("") is None


def test_evaluate_lxd_host_version():
    for v_vuln, exp_fix in [((4, 0, 17), "4.0.18"), ((5, 0, 13), "5.0.14"), ((5, 21, 11), "5.21.12"), ((6, 10, 3), "6.10.4")]:
        vuln, fixed, _ = evaluate_lxd_host_version(*v_vuln)
        assert vuln is True
        assert fixed == exp_fix

    for v_ok in [(4, 0, 18), (5, 0, 14), (5, 21, 12), (6, 10, 4)]:
        vuln, _, _ = evaluate_lxd_host_version(*v_ok)
        assert vuln is False


def test_lxd_host_escape_run_audit_and_local_scan(tmp_path):
    res_v = CanonicalLxdHostEscapeAuditPlugin("lxd.example.local", {"version": "5.21.11"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert res_v["cve"] == LXD_HOST_ESCAPE_CVES
    assert len(res_v["cve"]) == 9
    assert res_v["cvss"] == 9.9
    assert res_v["fixed_version"] == "5.21.12"

    res_ok = CanonicalLxdHostEscapeAuditPlugin("lxd.example.local", {"version": "6.10.4"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "lxd-1.0.json").write_text('{"environment": {"server_version": "5.0.13"}}', encoding="utf-8")
    (tmp_path / "lxd.yaml").write_text("config:\n  restricted: true\n  network: ovn\n", encoding="utf-8")
    res_dir = CanonicalLxdHostEscapeAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "5.0.13"
    assert res_dir["fixed_version"] == "5.0.14"
    assert res_dir["config_indicators"]["restricted_projects"] == "configured"
    assert res_dir["config_indicators"]["ovn_networking"] == "configured"


def test_lxd_host_escape_api_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = b'{"type": "sync", "metadata": {"environment": {"server_version": "6.10.3"}}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = CanonicalLxdHostEscapeAuditPlugin("https://lxd.example.local:8443").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "6.10.3"
    assert res["fixed_version"] == "6.10.4"
    assert len(res["cve"]) == 9
