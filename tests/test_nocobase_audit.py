from unittest.mock import MagicMock, patch

from plugins.nocobase.nocobase_cve_2026_163905_audit import (
    NocoBaseComplianceAuditPlugin,
    evaluate_nocobase_version,
    parse_nocobase_version,
)


def test_parse_nocobase_version():
    assert parse_nocobase_version("2.2.58") == (2, 2, 58, "")
    assert parse_nocobase_version("v2.2.59") == (2, 2, 59, "")
    assert parse_nocobase_version("2.2.59-alpha.1") == (2, 2, 59, "alpha.1")
    assert parse_nocobase_version(
        '{"data": {"version": "2.2.58", "lang": "en-US"}}'
    ) == (2, 2, 58, "")
    assert parse_nocobase_version("nocobase/nocobase:2.2.57") == (2, 2, 57, "")
    assert parse_nocobase_version("") is None


def test_evaluate_nocobase_version():
    assert evaluate_nocobase_version(2, 2, 58)[0] is True
    assert evaluate_nocobase_version(2, 2, 59, "alpha.1")[0] is True
    assert evaluate_nocobase_version(2, 2, 59)[0] is False
    assert evaluate_nocobase_version(2, 3, 0)[0] is False


def test_nocobase_run_audit_and_local_scan(tmp_path):
    res_vuln = NocoBaseComplianceAuditPlugin(
        "nocobase.example.com", {"version": "2.2.58"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == "CVE-2026-163905"
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "2.2.59"

    res_ok = NocoBaseComplianceAuditPlugin(
        "nocobase.example.com", {"version": "2.2.59"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  app:\n    image: nocobase/nocobase:2.2.56\n"
        "    environment:\n      - ALLOW_SIGNUP=true\n",
        encoding="utf-8",
    )
    res_dir = NocoBaseComplianceAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "2.2.56"
    assert res_dir["config_indicators"]["nocobase_detected"] == "true"


def test_nocobase_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"data": {"version": "2.2.58", "lang": "en-US"}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = NocoBaseComplianceAuditPlugin("nocobase.example.com", {"port": 13000}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2.2.58"
    assert res["fixed_version"] == "2.2.59"
