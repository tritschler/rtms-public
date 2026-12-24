from unittest.mock import MagicMock, patch

from plugins.milvus.milvus_cve_2026_158813_audit import (
    MilvusManagementAuditPlugin,
    evaluate_milvus_version,
    parse_milvus_version,
)


def test_parse_milvus_version():
    assert parse_milvus_version("2.6.20") == (2, 6, 20)
    assert parse_milvus_version("v3.0.2") == (3, 0, 2)
    assert parse_milvus_version('milvus_build_info{git_commit="abc",version="v2.6.24"} 1') == (
        2,
        6,
        24,
    )
    assert parse_milvus_version("image: milvusdb/milvus:v2.6.25") == (2, 6, 25)
    assert parse_milvus_version("") is None


def test_evaluate_milvus_version():
    assert evaluate_milvus_version(2, 6, 15)[0] is False
    assert evaluate_milvus_version(2, 6, 16)[0] is True
    assert evaluate_milvus_version(2, 6, 24)[0] is True
    assert evaluate_milvus_version(2, 6, 25)[0] is False
    assert evaluate_milvus_version(3, 0, 0)[0] is True
    assert evaluate_milvus_version(3, 0, 2)[0] is True
    assert evaluate_milvus_version(3, 0, 3)[0] is False


def test_milvus_run_audit_and_local_scan(tmp_path):
    res_vuln = MilvusManagementAuditPlugin("milvus.example.local", {"version": "2.6.20"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-158813"]
    assert res_vuln["cvss"] == 9.3
    assert res_vuln["fixed_version"] == "2.6.25"

    res_ok = MilvusManagementAuditPlugin("milvus.example.local", {"version": "3.0.3"}).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text("image: milvusdb/milvus:v3.0.1\n", encoding="utf-8")
    (tmp_path / "milvus.yaml").write_text(
        "common:\n  security:\n    authorizationEnabled: true\n",
        encoding="utf-8",
    )
    res_dir = MilvusManagementAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.0.1"
    assert res_dir["fixed_version"] == "3.0.3"
    assert res_dir["config_indicators"]["authorizationEnabled"] == "true"


def test_milvus_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.read.return_value = b'milvus_build_info{git_commit="deadbeef",version="v2.6.22"} 1\n'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = MilvusManagementAuditPlugin("http://milvus.example.local:9091").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "2.6.22"
    assert res["fixed_version"] == "2.6.25"
