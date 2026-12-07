from unittest.mock import MagicMock, patch

from plugins.memphis.memphis_cve_2026_145825_audit import (
    MemphisAuditPlugin,
    is_memphis_version_vulnerable,
    parse_memphis_version,
)


def test_parse_memphis_version():
    assert parse_memphis_version("1.4.4") == (1, 4, 4)
    assert parse_memphis_version("v1.4.2") == (1, 4, 2)
    assert parse_memphis_version("Memphis v1.4.4") == (1, 4, 4)
    assert parse_memphis_version('{"memphis_version": "1.4.3"}') == (1, 4, 3)
    assert parse_memphis_version('{"broker_version": "1.4.5"}') == (1, 4, 5)
    assert parse_memphis_version("") is None


def test_is_memphis_version_vulnerable():
    assert is_memphis_version_vulnerable((1, 3, 0)) == (True, "1.4.5")
    assert is_memphis_version_vulnerable((1, 4, 4)) == (True, "1.4.5")
    assert is_memphis_version_vulnerable((1, 4, 5)) == (False, "1.4.5")
    assert is_memphis_version_vulnerable((1, 5, 0)) == (False, "1.4.5")
    assert is_memphis_version_vulnerable((2, 0, 0)) == (False, "1.4.5")


def test_memphis_run_audit_supplied_version():
    res_vuln = MemphisAuditPlugin(
        "http://memphis.example.local:9000", {"memphis_version": "1.4.4"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-145825"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["detected_version"] == "1.4.4"
    assert res_vuln["fixed_version"] == "1.4.5"

    res_ok = MemphisAuditPlugin(
        "http://memphis.example.local:9000", {"memphis_version": "1.4.5"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    res_bad = MemphisAuditPlugin(
        "http://memphis.example.local:9000", {"memphis_version": "unknown"}
    ).run_audit()
    assert res_bad["status"] == "Inconclusive"


def test_memphis_run_audit_passive_probe():
    mock_resp = MagicMock()
    mock_resp.headers.items.return_value = [("Content-Type", "application/json")]
    mock_resp.read.return_value = b'{"service":"memphis","broker_version":"1.4.4"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MemphisAuditPlugin("http://memphis.example.local:9000").run_audit()
        assert res["status"] == "Vulnerable"
        assert res["detected_version"] == "1.4.4"
