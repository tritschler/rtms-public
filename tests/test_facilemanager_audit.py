from unittest.mock import MagicMock, patch

from plugins.facilemanager.facilemanager_cve_2026_159443_audit import (
    FacileManagerAuditPlugin,
    evaluate_facilemanager_version,
    parse_facilemanager_version,
)


def test_parse_facilemanager_version():
    assert parse_facilemanager_version("6.0.10") == (6, 0, 10)
    assert parse_facilemanager_version("v6.0.11") == (6, 0, 11)
    assert parse_facilemanager_version("$fm_version = '6.0.9';") == (6, 0, 9)
    assert parse_facilemanager_version("Powered by facileManager 6.0.10") == (6, 0, 10)
    assert parse_facilemanager_version("") is None


def test_evaluate_facilemanager_version():
    assert evaluate_facilemanager_version(5, 4, 0)[0] is True
    assert evaluate_facilemanager_version(6, 0, 10)[0] is True
    assert evaluate_facilemanager_version(6, 0, 11)[0] is False
    assert evaluate_facilemanager_version(6, 1, 0)[0] is False


def test_facilemanager_run_audit_and_local_scan(tmp_path):
    res_vuln = FacileManagerAuditPlugin("fm.example.local", {"version": "6.0.10"}).run_audit()
    assert res_vuln["status"] == "Vulnerable"
    assert res_vuln["cve"] == ["CVE-2026-159443"]
    assert res_vuln["cvss"] == 10.0
    assert res_vuln["fixed_version"] == "6.0.11"

    res_ok = FacileManagerAuditPlugin("fm.example.local", {"version": "6.0.11"}).run_audit()
    assert res_ok["status"] == "OK"

    mod_dir = tmp_path / "fm-modules" / "facileManager"
    mod_dir.mkdir(parents=True)
    (mod_dir / "variables.inc.php").write_text("<?php\n$fm_version = '6.0.9';\n", encoding="utf-8")
    res_dir = FacileManagerAuditPlugin(str(tmp_path)).run_audit()
    assert res_dir["status"] == "Vulnerable"
    assert res_dir["detected_version"] == "6.0.9"
    assert res_dir["fixed_version"] == "6.0.11"


def test_facilemanager_http_probe_mocked():
    mock_html = MagicMock()
    mock_html.headers = {}
    mock_html.read.return_value = b"<html><footer>facileManager v6.0.10</footer></html>"
    mock_html.__enter__.return_value = mock_html

    with patch("urllib.request.urlopen", return_value=mock_html):
        res = FacileManagerAuditPlugin("https://fm.example.local").run_audit()
    assert res["status"] == "Vulnerable"
    assert res["detected_version"] == "6.0.10"
    assert res["fixed_version"] == "6.0.11"
