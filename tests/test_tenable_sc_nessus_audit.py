import json
from unittest.mock import MagicMock, patch

from plugins.tenable_sc_nessus.tenable_sc_nessus_cve_2026_131888_audit import (
    NESSUS_CVES,
    SECURITY_CENTER_CVES,
    TenableScNessusAuditPlugin,
    evaluate_tenable_version,
    parse_tenable_version,
)


def test_parse_tenable_version():
    assert parse_tenable_version("6.9.0") == (6, 9, 0, "security_center")
    assert parse_tenable_version("Tenable Security Center 6.10.0") == (
        6,
        10,
        0,
        "security_center",
    )
    assert parse_tenable_version("Tenable.sc 6.7.1") == (6, 7, 1, "security_center")
    assert parse_tenable_version("10.12.4") == (10, 12, 4, "nessus")
    assert parse_tenable_version("Nessus 10.12.5") == (10, 12, 5, "nessus")
    assert parse_tenable_version("FROM tenable/nessus:10.11.2-ubuntu") == (
        10,
        11,
        2,
        "nessus",
    )
    assert parse_tenable_version("") is None


def test_evaluate_tenable_version():
    # Security Center < 6.10.0 -> Vulnerable to 3 CVEs (max CVSS 9.9)
    vuln, cves, cvss, fixed, _ = evaluate_tenable_version(6, 9, 0, "security_center")
    assert vuln is True
    assert cves == SECURITY_CENTER_CVES
    assert cvss == 9.9
    assert fixed == "6.10.0"

    # Security Center >= 6.10.0 -> OK
    vuln, cves, cvss, _, _ = evaluate_tenable_version(6, 10, 0, "security_center")
    assert vuln is False
    assert cves == []
    assert cvss == 0.0

    # Nessus < 10.12.5 -> Vulnerable to CVE-2026-103947 (CVSS 9.1)
    vuln, cves, cvss, fixed, _ = evaluate_tenable_version(10, 12, 4, "nessus")
    assert vuln is True
    assert cves == NESSUS_CVES
    assert cvss == 9.1
    assert fixed == "10.12.5"

    # Nessus >= 10.12.5 -> OK
    vuln, cves, cvss, _, _ = evaluate_tenable_version(10, 12, 5, "nessus")
    assert vuln is False
    assert cves == []
    assert cvss == 0.0


def test_tenable_run_audit_and_local_scan(tmp_path):
    res_sc = TenableScNessusAuditPlugin("sc.example.local", {"version": "6.9.0"}).run_audit()
    assert res_sc["status"] == "Vulnerable"
    assert res_sc["detected_product"] == "security_center"
    assert len(res_sc["cve"]) == 3
    assert res_sc["cvss"] == 9.9

    res_sc_ok = TenableScNessusAuditPlugin("sc.example.local", {"version": "6.10.0"}).run_audit()
    assert res_sc_ok["status"] == "OK"

    res_n = TenableScNessusAuditPlugin(
        "nessus.example.local", {"version": "10.12.4", "product": "nessus"}
    ).run_audit()
    assert res_n["status"] == "Vulnerable"
    assert res_n["detected_product"] == "nessus"
    assert res_n["cve"] == ["CVE-2026-103947"]
    assert res_n["cvss"] == 9.1

    res_bad = TenableScNessusAuditPlugin("sc.example.local", {"version": "invalid"}).run_audit()
    assert res_bad["status"] == "Inconclusive"

    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  nessus:\n    image: tenable/nessus:10.12.3-ubuntu\n",
        encoding="utf-8",
    )
    res_dir = TenableScNessusAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_product"] == "nessus"
    assert res_dir["detected_version"] == "10.12.3"


def test_tenable_security_center_rest_probe_mocked():
    payload = json.dumps(
        {"response": {"version": "6.8.1", "buildID": "20260401", "releaseID": "1"}}
    ).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.read.return_value = payload
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = TenableScNessusAuditPlugin(
            "https://sc.example.local", {"product": "security_center"}
        ).run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_product"] == "security_center"
    assert res["detected_version"] == "6.8.1"
    assert res["metadata"]["build_id"] == "20260401"


def test_tenable_nessus_properties_probe_mocked():
    payload = json.dumps(
        {
            "server_version": "10.12.4",
            "nessus_type": "Nessus Professional",
            "server_build": "20031",
        }
    ).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_resp.headers = {"Server": "NessusWWW", "Content-Type": "application/json"}
    mock_resp.read.return_value = payload
    mock_resp.__enter__.return_value = mock_resp

    with patch("urllib.request.urlopen", return_value=mock_resp):
        res = TenableScNessusAuditPlugin("https://nessus.example.local:8834").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_product"] == "nessus"
    assert res["detected_version"] == "10.12.4"
    assert res["fixed_version"] == "10.12.5"
    assert res["metadata"]["nessus_type"] == "Nessus Professional"
