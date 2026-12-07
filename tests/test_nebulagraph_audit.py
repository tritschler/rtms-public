from unittest.mock import MagicMock, patch

from plugins.nebulagraph.nebulagraph_cve_2026_145810_audit import (
    NebulaGraphAuditPlugin,
    is_nebulagraph_version_vulnerable,
    parse_nebulagraph_version,
)


def test_parse_nebulagraph_version():
    assert parse_nebulagraph_version("3.8.0") == (3, 8, 0)
    assert parse_nebulagraph_version("v3.6.0") == (3, 6, 0)
    assert parse_nebulagraph_version("NebulaGraph 3.8.0") == (3, 8, 0)
    assert parse_nebulagraph_version("nebula-metad version 3.7.1") == (3, 7, 1)
    assert parse_nebulagraph_version('nebula_build_info{version="3.8.0"}') == (3, 8, 0)
    assert parse_nebulagraph_version('{"nebula_version": "3.8.1"}') == (3, 8, 1)
    assert parse_nebulagraph_version("") is None


def test_is_nebulagraph_version_vulnerable():
    assert is_nebulagraph_version_vulnerable((3, 5, 0)) == (True, "3.8.1")
    assert is_nebulagraph_version_vulnerable((3, 8, 0)) == (True, "3.8.1")
    assert is_nebulagraph_version_vulnerable((3, 8, 1)) == (False, "3.8.1")
    assert is_nebulagraph_version_vulnerable((3, 9, 0)) == (False, "3.8.1")
    assert is_nebulagraph_version_vulnerable((4, 0, 0)) == (False, "3.8.1")


def test_nebulagraph_run_audit_supplied_version():
    res_vuln = NebulaGraphAuditPlugin(
        "http://nebula-metad.example.local:19559", {"nebulagraph_version": "3.8.0"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-145810"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["detected_version"] == "3.8.0"
    assert res_vuln["fixed_version"] == "3.8.1"

    res_ok = NebulaGraphAuditPlugin(
        "http://nebula-metad.example.local:19559", {"nebulagraph_version": "3.8.1"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = NebulaGraphAuditPlugin(
        "http://nebula-metad.example.local:19559", {"nebulagraph_version": "unknown"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_nebulagraph_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Content-Type", "application/json")]
    mock_resp.read.return_value = b'{"status":"running","git_info_sha":"abc123","version":"3.8.0"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = NebulaGraphAuditPlugin("http://nebula-metad.example.local:19559").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "3.8.0"
