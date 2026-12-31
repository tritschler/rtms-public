from unittest.mock import MagicMock, patch

from plugins.kroki.kroki_cve_2026_162920_audit import (
    KrokiComplianceAuditPlugin,
    evaluate_kroki_version,
    parse_kroki_version,
)


def test_parse_kroki_version():
    assert parse_kroki_version("0.37.0") == (0, 37, 0)
    assert parse_kroki_version("v0.37.1") == (0, 37, 1)
    assert parse_kroki_version("yuzutech/kroki:0.36.2") == (0, 36, 2)
    assert (
        parse_kroki_version('{"status":"pass","version":{"kroki":{"number":"0.37.0"}}}')
        == (0, 37, 0)
    )
    assert parse_kroki_version("") is None


def test_evaluate_kroki_version():
    assert evaluate_kroki_version(0, 37, 0)[0] is True
    assert evaluate_kroki_version(0, 37, 1)[0] is False
    assert evaluate_kroki_version(0, 38, 0)[0] is False


def test_kroki_run_audit_and_local_scan(tmp_path):
    res_vuln = KrokiComplianceAuditPlugin("kroki.example.local", {"version": "0.37.0"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-162920"
    assert res_vuln["cvss"] == 9.8
    assert res_vuln["fixed_version"] == "0.37.1"

    res_ok = KrokiComplianceAuditPlugin("kroki.example.local", {"version": "0.37.1"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  kroki:\n    image: yuzutech/kroki:0.36.5\n    environment:\n      - KROKI_SAFE_MODE=secure\n",
        encoding="utf-8",
    )
    res_dir = KrokiComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "0.36.5"
    assert res_dir["config_indicators"]["safe_mode_configured"] == "true"


def test_kroki_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = (
        b'{"status":"pass","version":{"kroki":{"number":"0.37.0","build_hash":"abc"}}}'
    )
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = KrokiComplianceAuditPlugin("kroki.example.local", {"port": 8000}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "0.37.0"
    assert res["fixed_version"] == "0.37.1"
