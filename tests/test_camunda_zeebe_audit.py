from unittest.mock import MagicMock, patch

from plugins.camunda_zeebe.camunda_zeebe_cve_2026_77229_audit import (
    CamundaZeebeTransportAuditPlugin,
    evaluate_camunda_zeebe_version,
    parse_camunda_zeebe_version,
)


def test_parse_camunda_zeebe_version():
    assert parse_camunda_zeebe_version("8.9.17") == (8, 9, 17, None)
    assert parse_camunda_zeebe_version("8.10.0-alpha5") == (8, 10, 0, 5)
    assert parse_camunda_zeebe_version('{"build":{"version":"8.9.12"}}') == (8, 9, 12, None)
    assert parse_camunda_zeebe_version("image: camunda/zeebe:8.9.15") == (8, 9, 15, None)
    assert parse_camunda_zeebe_version("") is None


def test_evaluate_camunda_zeebe_version():
    assert evaluate_camunda_zeebe_version(8, 9, 0, None)[0] is True
    assert evaluate_camunda_zeebe_version(8, 9, 17, None)[0] is True
    assert evaluate_camunda_zeebe_version(8, 9, 18, None)[0] is False
    assert evaluate_camunda_zeebe_version(8, 10, 0, 4)[0] is True
    assert evaluate_camunda_zeebe_version(8, 10, 0, 5)[0] is True
    assert evaluate_camunda_zeebe_version(8, 10, 0, 6)[0] is False
    assert evaluate_camunda_zeebe_version(8, 10, 0, None)[0] is False
    assert evaluate_camunda_zeebe_version(8, 8, 20, None)[0] is False


def test_camunda_zeebe_run_audit_and_local_scan(tmp_path):
    res_vuln = CamundaZeebeTransportAuditPlugin("camunda.example.local", {"version": "8.9.17"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-77229"]
    assert res_vuln["cvss"] == 9.2
    assert res_vuln["fixed_version"] == "8.9.18"

    res_alpha = CamundaZeebeTransportAuditPlugin("camunda.example.local", {"version": "8.10.0-alpha5"}).run_audit()
    assert res_alpha["status"] == "Vulnerable"
    assert res_alpha["fixed_version"] == "8.10.0"

    res_ok = CamundaZeebeTransportAuditPlugin("camunda.example.local", {"version": "8.9.18"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  zeebe:\n    image: camunda/zeebe:8.9.16\n",
        encoding="utf-8",
    )
    res_dir = CamundaZeebeTransportAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "8.9.16"


def test_camunda_zeebe_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = b'{"app":{"name":"Camunda Zeebe"},"build":{"version":"8.9.14"}}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = CamundaZeebeTransportAuditPlugin("https://camunda.example.local:8080").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "8.9.14"
    assert res["fixed_version"] == "8.9.18"
