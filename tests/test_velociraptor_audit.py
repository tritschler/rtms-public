from unittest.mock import MagicMock, patch

from plugins.velociraptor.velociraptor_cve_2026_156984_audit import (
    VelociraptorAuditPlugin,
    evaluate_velociraptor_version,
    parse_velociraptor_version,
)


def test_parse_velociraptor_version():
    assert parse_velociraptor_version("0.77.5") == (0, 77, 5, ())
    assert parse_velociraptor_version("v0.77.6") == (0, 77, 6, ())
    assert parse_velociraptor_version('velociraptor_build_info{version="0.77.4"}') == (0, 77, 4, ())
    assert parse_velociraptor_version("image: ghcr.io/velocidex/velociraptor:v0.77.5") == (0, 77, 5, ())
    assert parse_velociraptor_version('{"name": "velociraptor", "version": "0.77.3"}') == (0, 77, 3, ())
    assert parse_velociraptor_version("") is None


def test_evaluate_velociraptor_version():
    assert evaluate_velociraptor_version((0, 77, 0, ()))[0] is True
    assert evaluate_velociraptor_version((0, 77, 5, ()))[0] is True
    assert evaluate_velociraptor_version((0, 77, 6, ("rc", 1)))[0] is True
    assert evaluate_velociraptor_version((0, 77, 6, ()))[0] is False
    assert evaluate_velociraptor_version((0, 78, 0, ()))[0] is False


def test_velociraptor_run_audit_and_local_scan(tmp_path):
    res_vuln = VelociraptorAuditPlugin(
        "velociraptor.example.local", {"version": "0.77.5"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-156984"]
    assert res_vuln["cvss"] == 9.6
    assert res_vuln["fixed_version"] == "0.77.6"

    res_ok = VelociraptorAuditPlugin(
        "velociraptor.example.local", {"version": "0.77.6"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "server.config.yaml").write_text(
        "version: 0.77.4\nGUI:\n  bind_port: 8889\n  public_url: https://velo.example.local/app/index.html\n",
        encoding="utf-8",
    )
    res_dir = VelociraptorAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "0.77.4"
    assert res_dir["config_indicators"]["gui_config_referenced"] == "true"


def test_velociraptor_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Content-Type": "text/plain"}
    mock_resp.read.return_value = b'velociraptor_build_info{version="0.77.5"} 1\n'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = VelociraptorAuditPlugin("velociraptor.example.local", {"port": 8889}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "0.77.5"
    assert res["fixed_version"] == "0.77.6"
