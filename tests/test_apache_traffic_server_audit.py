from unittest.mock import MagicMock, patch

from plugins.apache_traffic_server.apache_traffic_server_cve_2026_150536_audit import (
    ATS_9X_CVES,
    ATS_ALL_CVES,
    ApacheTrafficServerAuditPlugin,
    evaluate_ats_version,
    parse_ats_version,
)


def test_parse_ats_version():
    assert parse_ats_version("10.2.1") == (10, 2, 1)
    assert parse_ats_version("ATS/9.2.16") == (9, 2, 16)
    assert (
        parse_ats_version("http/1.1 edge01 (ApacheTrafficServer/10.1.5 [uScMsSf])")
        == (10, 1, 5)
    )
    assert parse_ats_version("FROM apache/trafficserver:10.2.2") == (10, 2, 2)
    assert parse_ats_version("") is None


def test_evaluate_ats_version():
    # 9.2.16 -> 3 CVEs
    vuln, cves, cvss, fixed, _ = evaluate_ats_version(9, 2, 16)
    assert vuln is True
    assert cves == ATS_9X_CVES
    assert cvss == 9.2
    assert fixed == "9.2.17"

    # 10.1.5 and 10.2.1 -> all 6 CVEs
    for v_tuple in [(10, 0, 0), (10, 1, 5), (10, 2, 0), (10, 2, 1)]:
        vuln, cves, cvss, fixed, _ = evaluate_ats_version(*v_tuple)
        assert vuln is True
        assert cves == ATS_ALL_CVES
        assert cvss == 9.2
        assert fixed == "10.2.2"

    # Patched versions
    for v_tuple in [(9, 2, 17), (10, 2, 2), (10, 3, 0)]:
        vuln, cves, cvss, _, _ = evaluate_ats_version(*v_tuple)
        assert vuln is False
        assert cves == []
        assert cvss == 0.0


def test_ats_run_audit_and_local_scan(tmp_path):
    res_v = ApacheTrafficServerAuditPlugin("edge.example.local", {"version": "10.2.1"}).run_audit()
    assert res_v["status"] == "Vulnerable"
    assert len(res_v["cve"]) == 6
    assert res_v["cvss"] == 9.2
    assert res_v["fixed_version"] == "10.2.2"

    res_9 = ApacheTrafficServerAuditPlugin("edge.example.local", {"version": "9.2.16"}).run_audit()
    assert res_9["status"] == "Vulnerable"
    assert len(res_9["cve"]) == 3
    assert res_9["fixed_version"] == "9.2.17"

    res_ok = ApacheTrafficServerAuditPlugin("edge.example.local", {"version": "10.2.2"}).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = ApacheTrafficServerAuditPlugin("edge.example.local", {"version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  ats:\n    image: apache/trafficserver:10.2.0\n",
        encoding="utf-8",
    )
    (tmp_path / "plugin.config").write_text(
        "stale_response.so\nprefetch.so --cmcd-nor\nwasm.so\n",
        encoding="utf-8",
    )
    (tmp_path / "records.yaml").write_text(
        "ts:\n  ssl:\n    ocsp:\n      enabled: 1\n",
        encoding="utf-8",
    )
    res_dir = ApacheTrafficServerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "10.2.0"
    assert res_dir["config_indicators"]["plugin_stale_response"] == "enabled"
    assert res_dir["config_indicators"]["plugin_prefetch"] == "enabled"
    assert res_dir["config_indicators"]["plugin_wasm"] == "enabled"
    assert res_dir["config_indicators"]["ocsp_stapling"] == "enabled"


def test_ats_http_header_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {
        "Server": "ATS/9.2.16",
        "Via": "https/1.1 cdn01 (ApacheTrafficServer/9.2.16)",
    }
    mock_resp.__enter__.return_value = mock_resp
    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ApacheTrafficServerAuditPlugin("https://cdn.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "9.2.16"
    assert res["fixed_version"] == "9.2.17"
    assert len(res["cve"]) == 3
