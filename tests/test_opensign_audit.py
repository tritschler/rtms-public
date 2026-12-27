from unittest.mock import MagicMock, patch

from plugins.opensign.opensign_cve_2026_160414_audit import (
    OpenSignAuditPlugin,
    evaluate_opensign_version,
    parse_opensign_version,
)


def test_parse_opensign_version():
    assert parse_opensign_version("3.3.3") == (3, 3, 3, ())
    assert parse_opensign_version("v3.3.4") == (3, 3, 4, ())
    assert parse_opensign_version('{"appVersion": "3.3.2"}') == (3, 3, 2, ())
    assert parse_opensign_version("image: opensignlabs/opensign:3.3.1") == (3, 3, 1, ())
    assert parse_opensign_version("") is None


def test_evaluate_opensign_version():
    assert evaluate_opensign_version((3, 3, 0, ()))[0] is True
    assert evaluate_opensign_version((3, 3, 3, ()))[0] is True
    assert evaluate_opensign_version((3, 3, 4, ("rc", 1)))[0] is True
    assert evaluate_opensign_version((3, 3, 4, ()))[0] is False
    assert evaluate_opensign_version((3, 4, 0, ()))[0] is False


def test_opensign_run_audit_and_local_scan(tmp_path):
    res_vuln = OpenSignAuditPlugin("sign.example.local", {"version": "3.3.3"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-160414"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "3.3.4"

    res_ok = OpenSignAuditPlugin("sign.example.local", {"version": "3.3.4"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  opensign:\n    image: opensignlabs/opensign:3.3.2\n",
        encoding="utf-8",
    )
    res_dir = OpenSignAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.3.2"
    assert res_dir["config_indicators"]["opensign_container_detected"] == "true"


def test_opensign_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = b'{"name": "opensign", "appVersion": "3.3.3"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = OpenSignAuditPlugin("https://sign.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.3.3"
    assert res["fixed_version"] == "3.3.4"
