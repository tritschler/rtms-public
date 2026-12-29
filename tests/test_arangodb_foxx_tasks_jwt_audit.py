import io
from unittest.mock import MagicMock, patch

from plugins.arangodb_foxx_tasks_jwt.arangodb_foxx_tasks_jwt_cve_2026_161268_audit import (
    ArangoDBFoxxTasksJwtAuditPlugin,
    evaluate_arangodb_version,
    parse_arangodb_version,
)


def test_parse_arangodb_version():
    assert parse_arangodb_version("3.12.11") == (3, 12, 11, ())
    assert parse_arangodb_version('{"server":"arango","version":"3.12.10"}') == (3, 12, 10, ())
    assert parse_arangodb_version("image: arangodb/arangodb:3.12.8") == (3, 12, 8, ())
    assert parse_arangodb_version('{"name":"arangodb","version":"3.12.12"}') == (3, 12, 12, ())
    assert parse_arangodb_version("") is None


def test_evaluate_arangodb_version():
    vuln_31211, cves_31211, fixed_31211, cvss_31211, _ = evaluate_arangodb_version((3, 12, 11, ()))
    assert vuln_31211 is True
    assert cves_31211 == ["CVE-2026-161268"]
    assert fixed_31211 == "3.12.12"
    assert cvss_31211 == 9.9

    vuln_3129, cves_3129, _, _, _ = evaluate_arangodb_version((3, 12, 9, ()))
    assert vuln_3129 is True
    assert set(cves_3129) == {
        "CVE-2026-161268",
        "CVE-2026-161281",
        "CVE-2026-161262",
        "CVE-2026-161269",
    }

    vuln_3128, cves_3128, _, _, _ = evaluate_arangodb_version((3, 12, 8, ()))
    assert vuln_3128 is True
    assert set(cves_3128) == {
        "CVE-2026-161268",
        "CVE-2026-161281",
        "CVE-2026-161273",
        "CVE-2026-161262",
        "CVE-2026-161269",
    }

    vuln_311, cves_311, _, _, _ = evaluate_arangodb_version((3, 11, 14, ()))
    assert vuln_311 is True
    assert "CVE-2026-161262" in cves_311
    assert "CVE-2026-161268" in cves_311

    ok_31212, _, _, _, _ = evaluate_arangodb_version((3, 12, 12, ()))
    assert ok_31212 is False


def test_arangodb_run_audit_and_local_scan(tmp_path):
    res_vuln = ArangoDBFoxxTasksJwtAuditPlugin(
        "arangodb.example.local", {"version": "3.12.11"}
    ).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-161268"]
    assert res_vuln["cvss"] == 9.9
    assert res_vuln["fixed_version"] == "3.12.12"

    res_ok = ArangoDBFoxxTasksJwtAuditPlugin(
        "arangodb.example.local", {"version": "3.12.12"}
    ).run_audit()
    assert res_ok["status"] == "OK"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  arangodb:\n    image: arangodb/arangodb:3.12.10\n",
        encoding="utf-8",
    )
    res_dir = ArangoDBFoxxTasksJwtAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "3.12.10"


def test_arangodb_http_probe_mocked():
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "ArangoDB"}
    mock_resp.read.return_value = b'{"server":"arango","version":"3.12.10"}'
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = ArangoDBFoxxTasksJwtAuditPlugin("arangodb.example.local", {"port": 8529}).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "3.12.10"
    assert res["fixed_version"] == "3.12.12"
