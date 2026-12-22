import json
from unittest.mock import MagicMock, patch

from plugins.nexus_repository_token_invalidation.nexus_repository_token_invalidation_cve_2026_154392_audit import (
    NexusRepositoryTokenInvalidationAuditPlugin,
    evaluate_nexus_version,
    parse_nexus_version,
)


def test_parse_nexus_version():
    assert parse_nexus_version("3.98.0") == (3, 98, 0)
    assert parse_nexus_version("Nexus/3.95.0-02 (PRO)") == (3, 95, 0)
    assert parse_nexus_version("?_v=3.99.0-01") == (3, 99, 0)
    assert parse_nexus_version('{"version": "3.97.1"}') == (3, 97, 1)
    assert parse_nexus_version("") is None


def test_evaluate_nexus_version():
    assert evaluate_nexus_version(3, 0, 0)[0] is True
    assert evaluate_nexus_version(3, 98, 2)[0] is True
    assert evaluate_nexus_version(3, 99, 0)[0] is False
    assert evaluate_nexus_version(4, 0, 0)[0] is False


def test_nexus_run_audit_and_local_scan(tmp_path):
    res_vuln = NexusRepositoryTokenInvalidationAuditPlugin(
        "nexus.example.local", {"version": "3.98.0"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-154392"]
    assert res_vuln["cvss"] == 9.1
    assert res_vuln["fixed_version"] == "3.99.0"

    res_ok = NexusRepositoryTokenInvalidationAuditPlugin(
        "nexus.example.local", {"version": "3.99.0"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "version.json").write_text(json.dumps({"version": "3.97.1"}), encoding="utf-8")
    res_dir = NexusRepositoryTokenInvalidationAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.97.1"


def test_nexus_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Nexus/3.98.0-01 (OSS)"}
    mock_resp.read.return_value = b"<html><title>Nexus Repository Manager</title></html>"
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = NexusRepositoryTokenInvalidationAuditPlugin("https://nexus.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.98.0"
    assert res["fixed_version"] == "3.99.0"
